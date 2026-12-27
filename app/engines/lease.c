// Holds the logins that came from Vault. Nothing here is ever written to a file or a log, and no message has a token,
// a password or a lease id in it. See `lease.h`.
#include "lease.h"
#include "begin.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// A login is renewed when this much of its time is left, a third of it, but at most a minute and at least a second.
enum { MOST_MARGIN = 60 };
// How long quitting waits for Vault to end the leases, in seconds. After that they run out by themselves.
enum { MOST_QUIT = 4 };
// What to do with a login that is held.
enum { REUSE, RENEW, FETCH };

typedef struct Held {
    struct Held *next;
    char *connection, *path;
    VaultWhere where;
    int kind;
    // `user` is null until there is one.
    VaultLogin login;
    // When the lease ends, and when the keeper may try again after Vault could not renew it.
    int64_t until, retry;
    // The windows that asked for it, one bit each.
    uint64_t windows;
    // Somebody is asking Vault about it. Nobody else touches it until then.
    bool busy;
    // It was let go while busy, so whoever is busy with it ends it.
    bool gone;
} Held;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
// Something is no longer busy, or a lease was ended.
static pthread_cond_t done = PTHREAD_COND_INITIALIZER;
static Held *held;
// How many requests are under way for a lease, which quitting waits for.
static int working, ending;
static bool keeping, quitting, registered;
// Time that a test added to the clock.
static int64_t ahead;
// Why the last lease could not be ended, until a window has said it.
static char complaint[240];

// Milliseconds that go on while the computer sleeps.
static int64_t now(void) {
    struct timespec t;
#ifdef CLOCK_BOOTTIME
    clock_gettime(CLOCK_BOOTTIME, &t);
#else
    clock_gettime(CLOCK_MONOTONIC, &t);
#endif
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000 + ahead;
}

static int64_t margin(uint32_t duration) {
    int64_t third = (int64_t)duration * 1000 / 3, most = MOST_MARGIN * 1000;
    return third > most ? most : third < 1000 ? 1000 : third;
}

static int step(int64_t left, uint32_t duration, bool renewable) {
    if (left <= 0) return FETCH;
    if (left > margin(duration)) return REUSE;
    return renewable ? RENEW : FETCH;
}

// Waits for `done`, for at most this long.
static void wait_done(int milliseconds) {
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_nsec += (long)milliseconds * 1000000;
    until.tv_sec += until.tv_nsec / 1000000000;
    until.tv_nsec %= 1000000000;
    pthread_cond_timedwait(&done, &lock, &until);
}

static bool start(void *(*does)(void *), void *arg) {
    pthread_t thread;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512u << 10);
    bool started = pthread_create(&thread, &attr, does, arg) == 0;
    pthread_attr_destroy(&attr);
    return started;
}

// Ending a lease, on a thread of its own so that nothing that closes ever waits for Vault.

typedef struct {
    VaultWhere where;
    char *lease, *path;
} Ending;

static VaultWhere where_copy(const VaultWhere *w) {
    return (VaultWhere){ copy_text(w->address), copy_text(w->namespace_), copy_text(w->cacert), copy_text(w->token_file), w->own_ca };
}

// With the lock held.
static void complain(const char *path) {
    snprintf(complaint, sizeof complaint, "Vault did not take back the login of %.60s. It ends by itself. Check that Vault runs and the token may revoke leases.", path);
}

void vault_late_begin(void) {
    pthread_mutex_lock(&lock);
    ending++;
    pthread_mutex_unlock(&lock);
}

void vault_late_end(void) {
    pthread_mutex_lock(&lock);
    ending--;
    pthread_cond_broadcast(&done);
    pthread_mutex_unlock(&lock);
}

void vault_lost(const char *path, bool unknown) {
    pthread_mutex_lock(&lock);
    if (unknown) snprintf(complaint, sizeof complaint, "Vault did not answer when asked for %.60s. A database user may remain until its time runs out.", path);
    else complain(path);
    pthread_mutex_unlock(&lock);
    session_wake();
}

static void *end_main(void *arg) {
    Ending *e = arg;
    bool ended = vault_revoke(&e->where, e->lease);
    pthread_mutex_lock(&lock);
    if (!ended) complain(e->path);
    pthread_mutex_unlock(&lock);
    if (!ended) session_wake();
    vault_place_free(&e->where);
    secret_wipe(e->lease);
    free(e->path);
    free(e);
    pthread_mutex_lock(&lock);
    ending--;
    pthread_cond_broadcast(&done);
    pthread_mutex_unlock(&lock);
    return NULL;
}

// With the lock held. Does nothing without a lease.
static void end_lease(const VaultWhere *where, const char *lease, const char *path) {
    if (!lease) return;
    Ending *e = calloc(1, sizeof *e);
    if (!e) abort();
    e->where = where_copy(where);
    e->lease = copy_text(lease);
    e->path = copy_text(path);
    ending++;
    if (start(end_main, e)) return;
    ending--;
    complain(path);
    vault_place_free(&e->where);
    secret_wipe(e->lease);
    free(e->path);
    free(e);
}

static void held_free(Held *h) {
    vault_forget(&h->login);
    vault_place_free(&h->where);
    free(h->connection);
    free(h->path);
    free(h);
}

// With the lock held. Takes it out of the list.
static void unlink_held(Held *h) {
    for (Held **at = &held; *at; at = &(*at)->next) if (*at == h) { *at = h->next; return; }
}

// With the lock held. Nobody needs it any more.
static void let_go(Held *h) {
    unlink_held(h);
    if (h->busy) { h->gone = true; return; }
    end_lease(&h->where, h->login.lease, h->path);
    held_free(h);
}

// With the lock held and `h` busy. Lets go of the lock while Vault is asked. True when the lease has time again.
static bool extend(Held *h) {
    uint32_t increment = h->login.duration, granted = 0;
    bool renewable = false;
    char *lease = copy_text(h->login.lease);
    pthread_mutex_unlock(&lock);
    int64_t asked = now();
    int how = vault_renew(&h->where, lease, increment, &granted, &renewable);
    secret_wipe(lease);
    pthread_mutex_lock(&lock);
    if (how == 1) {
        h->until = asked + (int64_t)granted * 1000;
        // So few seconds mean that the lease is near the longest it may last.
        h->login.renewable = renewable && (int64_t)granted * 1000 > margin(increment);
        return (int64_t)granted * 1000 > margin(increment);
    }
    if (how < 0) h->login.renewable = false;
    else h->retry = now() + margin(increment) / 4;
    return false;
}

// Renews what nears its end while it is held, so that the user of a session that is open stays.
static void *keep_main(void *arg) {
    (void)arg;
    pthread_mutex_lock(&lock);
    for (;;) {
        Held *due = NULL;
        for (Held *h = held, *next; h && !quitting; h = next) {
            next = h->next;
            if (h->busy || !h->login.lease) continue;
            int64_t left = h->until - now();
            // Vault has removed the user itself.
            if (left <= 0) { unlink_held(h); held_free(h); continue; }
            if (step(left, h->login.duration, h->login.renewable) == RENEW && now() >= h->retry) { due = h; break; }
        }
        if (!due) { wait_done(500); continue; }
        due->busy = true;
        working++;
        extend(due);
        due->busy = false;
        working--;
        if (due->gone) {
            end_lease(&due->where, due->login.lease, due->path);
            held_free(due);
        }
        pthread_cond_broadcast(&done);
    }
    return NULL;
}

static void copy_login(VaultLogin *to, const VaultLogin *from) {
    *to = (VaultLogin){ copy_text(from->user), copy_text(from->password), from->lease ? copy_text(from->lease) : NULL, from->duration, from->renewable };
}

static bool same_source(const Held *h, const VaultWhere *w, const VaultAsk *ask) {
    return h->kind == ask->kind && !strcmp(h->path, ask->path) && !strcmp(h->where.address, w->address)
        && !strcmp(h->where.namespace_, w->namespace_) && !strcmp(h->where.cacert, w->cacert) && !strcmp(h->where.token_file, w->token_file);
}

static Held *find_held(const char *connection) {
    for (Held *h = held; h; h = h->next) if (!strcmp(h->connection, connection)) return h;
    return NULL;
}

bool vault_hold(Session *s, const char *connection, const VaultAsk *ask, uint32_t window, VaultLogin *login, Result *r) {
    *login = (VaultLogin){ 0 };
    VaultWhere where;
    vault_place(ask, &where);
    pthread_mutex_lock(&lock);
    // Whatever way the app ends, the leases are ended first.
    if (!registered) { registered = true; atexit(vault_end_all); }
    Held *h;
    while ((h = find_held(connection)) && h->busy) wait_done(100);
    // Somebody left before this began. Whoever closes the session first and lets go after that leaves nothing behind.
    if (vault_stopped(s)) {
        pthread_mutex_unlock(&lock);
        vault_place_free(&where);
        result_fail(r, BQL_CANCELLED, "The connection was closed while Vault was asked.");
        return false;
    }
    // The connection now says something else, so what was read for it before is of no use.
    if (h && !same_source(h, &where, ask)) { let_go(h); h = NULL; }
    if (!h) {
        h = calloc(1, sizeof *h);
        if (!h) abort();
        h->connection = copy_text(connection);
        h->path = copy_text(ask->path);
        h->where = where_copy(&where);
        h->kind = ask->kind;
        h->next = held;
        held = h;
    }
    vault_place_free(&where);
    h->windows |= 1ull << (window % 64);
    h->busy = true;
    working++;

    int what = h->login.user ? step(h->until - now(), h->login.duration, h->login.renewable) : FETCH;
    if (what == RENEW && !extend(h)) what = FETCH;
    if (what == FETCH && !h->gone) {
        VaultLogin fresh;
        pthread_mutex_unlock(&lock);
        int64_t asked = now();
        // What is held was checked above to be what `ask` names, and only `ask` has the keys of a KV secret.
        bool got = vault_read_at(s, &h->where, ask, &fresh, r);
        pthread_mutex_lock(&lock);
        if (got) {
            // The one it takes the place of is of no use to anybody after this.
            if (h->login.lease && (!fresh.lease || strcmp(h->login.lease, fresh.lease))) end_lease(&h->where, h->login.lease, h->path);
            vault_forget(&h->login);
            h->login = fresh;
            h->until = asked + (int64_t)fresh.duration * 1000;
            h->retry = 0;
        } else if (h->login.user && h->until > now()) {
            // The one that is held still works, so a Vault that is away for a moment stops nobody.
            free(r->error);
            free(r->code);
            r->error = r->code = NULL;
            r->status = BQL_OK;
        } else {
            vault_forget(&h->login);
        }
    }

    h->busy = false;
    working--;
    bool gave = false;
    if (h->gone) {
        // Somebody disconnected while Vault was asked.
        end_lease(&h->where, h->login.lease, h->path);
        held_free(h);
        if (!r->error) result_fail(r, BQL_CANCELLED, "The connection was closed while Vault was asked.");
    } else {
        if (h->login.user) { copy_login(login, &h->login); gave = true; }
        // Without a lease there is nothing to follow, and the next time reads what is in Vault then.
        if (!h->login.lease) { unlink_held(h); held_free(h); }
        else if (!keeping) keeping = start(keep_main, NULL);
    }
    pthread_cond_broadcast(&done);
    pthread_mutex_unlock(&lock);
    return gave;
}

// Lets go for this window, or for all of them. The lease ends when no window holds it, and nothing waits for that.
void bql_vault_release(const uint8_t *connection, size_t len, uint32_t window, uint32_t everyone) {
    char *id = copy_bytes(connection, len);
    pthread_mutex_lock(&lock);
    Held *h = find_held(id);
    if (h) {
        h->windows &= everyone ? 0 : ~(1ull << (window % 64));
        if (!h->windows) let_go(h);
    }
    pthread_mutex_unlock(&lock);
    free(id);
}

void vault_end_all(void) {
    pthread_mutex_lock(&lock);
    quitting = true;
    while (held) let_go(held);
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    time_t until = t.tv_sec + MOST_QUIT;
    while ((working || ending) && t.tv_sec < until) {
        wait_done(100);
        clock_gettime(CLOCK_MONOTONIC, &t);
    }
    quitting = false;
    pthread_mutex_unlock(&lock);
}

// What could not be ended, said once. Returns its length, and keeps it when there is no room.
int64_t bql_vault_complaint(uint8_t *out, size_t room) {
    pthread_mutex_lock(&lock);
    size_t n = strlen(complaint);
    if (n && n <= room) {
        memcpy(out, complaint, n);
        complaint[0] = 0;
    }
    pthread_mutex_unlock(&lock);
    return (int64_t)n;
}

// The rest is for tests.

// How many milliseconds the held login of a connection has left, or -1 when none is held.
int64_t bql_vault_left(const uint8_t *connection, size_t len) {
    char *id = copy_bytes(connection, len);
    pthread_mutex_lock(&lock);
    Held *h = find_held(id);
    int64_t left = h && h->login.user ? h->until - now() : -1;
    pthread_mutex_unlock(&lock);
    free(id);
    return left;
}

// Moves the clock of the leases on, in place of waiting.
void bql_vault_later(uint64_t seconds) {
    pthread_mutex_lock(&lock);
    ahead += (int64_t)seconds * 1000;
    pthread_cond_broadcast(&done);
    pthread_mutex_unlock(&lock);
}

// What would be done with a login of `duration` seconds that has `left` milliseconds. 0 reuses it, 1 renews, 2 fetches.
uint32_t bql_vault_step(int64_t left, uint32_t duration, uint32_t renewable) { return (uint32_t)step(left, duration, renewable != 0); }
