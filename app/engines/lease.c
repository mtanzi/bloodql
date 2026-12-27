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
// How long a login stays for the next session after the last one gave back its share, in milliseconds.
enum { LINGER = 5000 };
// The longest the keeper sleeps while something is held, in milliseconds. Its clock stands still while the computer does.
enum { LONGEST_SLEEP = 5000 };
// How long before the Vault token ends somebody is told, in seconds.
enum { TOKEN_WARNING = 600 };

typedef struct Held {
    struct Held *next;
    char *connection, *path;
    VaultWhere where;
    int kind;
    // `user` is null until there is one.
    VaultLogin login;
    // When the lease ends, when the keeper may try again after Vault could not renew it, and when a login that no
    // session has a share of is ended.
    int64_t until, retry, idle;
    // What a session knows its share by, and how many sessions have one.
    uint64_t serial;
    uint32_t shares;
    // A session that asks may have it.
    bool takeable;
    // Another login took its place, or it was refused, so whoever has a share moves off it.
    bool over;
    // It ends as soon as no session has a share, without waiting for the next one.
    bool unkept;
    // Somebody is asking Vault about it. Nobody else touches it until then.
    bool busy;
    // It was ended while busy, so whoever is busy with it ends the lease.
    bool gone;
    // Vault would not renew it. It is tried again when the token file has changed, and said only the first time.
    bool refused, said_refused;
    // The token file as it was last seen, and when to ask how long its token has, or -1 for not again.
    uint64_t token;
    int64_t look;
} Held;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
// Something is no longer busy, or a lease was ended.
static pthread_cond_t done = PTHREAD_COND_INITIALIZER;
static Held *held;
// How many requests are under way for a lease, which quitting waits for.
static int working, ending;
static bool keeping, quitting, registered, over_for_good;
static uint64_t serials;
// Time that a test added to the clock.
static int64_t ahead;
// What a window has to say about a lease or the token, until it has.
static char complaint[240];
// The token file whose token was already said to end soon.
static uint64_t warned;

static void end_lease(const VaultWhere *where, const char *lease, const char *path);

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

#ifndef __APPLE__
// Its waits follow a clock that nobody can set back.
__attribute__((constructor)) static void steady(void) {
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&done, &attr);
    pthread_condattr_destroy(&attr);
}
#endif

// Waits for `done`, for at most this long. With the lock held.
static void wait_done(int64_t milliseconds) {
    struct timespec t = { .tv_sec = milliseconds / 1000, .tv_nsec = (long)(milliseconds % 1000) * 1000000 };
#ifdef __APPLE__
    pthread_cond_timedwait_relative_np(&done, &lock, &t);
#else
    struct timespec from;
    clock_gettime(CLOCK_MONOTONIC, &from);
    t.tv_sec += from.tv_sec;
    t.tv_nsec += from.tv_nsec;
    if (t.tv_nsec >= 1000000000) { t.tv_sec++; t.tv_nsec -= 1000000000; }
    pthread_cond_timedwait(&done, &lock, &t);
#endif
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

void vault_end_lease(const VaultWhere *where, const char *lease, const char *path) {
    pthread_mutex_lock(&lock);
    if (!registered) { registered = true; atexit(vault_end_all); }
    end_lease(where, lease, path);
    pthread_mutex_unlock(&lock);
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

// With the lock held. Ends it whatever shares there are.
static void let_go(Held *h) {
    unlink_held(h);
    if (h->busy) { h->gone = true; return; }
    end_lease(&h->where, h->login.lease, h->path);
    held_free(h);
}

// With the lock held. Ends a login that no session has a share of and that no other one will get.
static void settle(Held *h) {
    if (h->shares || h->busy) return;
    if (!h->takeable || h->unkept) let_go(h);
}

static Held *by_serial(uint64_t serial) {
    for (Held *h = held; h; h = h->next) if (h->serial == serial) return h;
    return NULL;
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
    if (how < 0) {
        h->login.renewable = false;
        h->refused = true;
        if (!h->said_refused) {
            h->said_refused = true;
            snprintf(complaint, sizeof complaint, "Vault would not renew the login of %.60s, so it ends with its lease. Run vault login again, or ask for a policy that may renew leases.", h->path);
            session_wake();
        }
    } else h->retry = now() + margin(increment) / 4;
    return false;
}

static void sooner(int64_t *next, int64_t in) {
    if (*next < 0 || in < *next) *next = in < 0 ? 0 : in;
}

// Asks how long the token of a held login has, and says so when that is not long. Lets go of the lock meanwhile.
static void look_at_token(Held *h) {
    VaultWhere where = where_copy(&h->where);
    uint64_t serial = h->serial, token = h->token;
    // Not again while this is under way.
    h->look = -1;
    pthread_mutex_unlock(&lock);
    int64_t asked = now();
    uint32_t seconds = 0;
    int how = vault_token_left(&where, &seconds);
    vault_place_free(&where);
    pthread_mutex_lock(&lock);
    Held *still = by_serial(serial);
    if (!still || still->token != token) return;
    if (how == 0) still->look = now() + 60000;
    if (how != 1 || !seconds) return;
    if (seconds > TOKEN_WARNING) {
        // Once more by then, since somebody may have made the token last longer.
        still->look = asked + (int64_t)(seconds - TOKEN_WARNING) * 1000;
    } else if (warned != token) {
        warned = token;
        uint32_t minutes = (seconds + 59) / 60;
        snprintf(complaint, sizeof complaint, "The Vault token ends in %u %s, and the database logins it made end with it. Run vault login again.", minutes, minutes == 1 ? "minute" : "minutes");
        session_wake();
    }
}

// Renews what nears its end while a session has a share of it, so that the user of an open session stays, and ends what
// has had no share for a while. It sleeps until the next of these is due, and for good while nothing is held.
static void *keep_main(void *arg) {
    (void)arg;
    pthread_mutex_lock(&lock);
    for (;;) {
        Held *due = NULL, *ask = NULL;
        int64_t next = -1;
        for (Held *h = held, *then; h && !quitting; h = then) {
            then = h->next;
            if (h->busy || !h->login.lease) continue;
            int64_t left = h->until - now();
            // Vault has removed the user itself.
            if (left <= 0) { unlink_held(h); held_free(h); continue; }
            sooner(&next, left);
            if (!h->shares) {
                if (now() >= h->idle) let_go(h);
                else sooner(&next, h->idle - now());
                continue;
            }
            uint64_t token = vault_token_stamp(&h->where);
            if (token != h->token) {
                h->token = token;
                h->look = 0;
                if (h->refused) {
                    h->refused = false;
                    h->login.renewable = true;
                    h->retry = 0;
                }
            }
            // A new token file is noticed by looking.
            sooner(&next, LONGEST_SLEEP);
            if (h->look >= 0) {
                if (now() >= h->look) { ask = h; break; }
                sooner(&next, h->look - now());
            }
            int what = step(left, h->login.duration, h->login.renewable);
            if (what == RENEW) {
                if (now() >= h->retry) { due = h; break; }
                sooner(&next, h->retry - now());
            } else if (what == REUSE && h->login.renewable) sooner(&next, left - margin(h->login.duration));
        }
        if (ask) { look_at_token(ask); continue; }
        if (!due) {
            if (next < 0) pthread_cond_wait(&done, &lock);
            else wait_done(next < LONGEST_SLEEP ? next + 1 : LONGEST_SLEEP);
            continue;
        }
        due->busy = true;
        working++;
        extend(due);
        due->busy = false;
        working--;
        if (due->gone) {
            end_lease(&due->where, due->login.lease, due->path);
            held_free(due);
        } else settle(due);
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

// The newest login that a session with these settings may have. A connection whose settings changed gets another one,
// and the sessions that still have the old settings keep theirs.
static Held *find_held(const char *connection, const VaultWhere *w, const VaultAsk *ask) {
    for (Held *h = held; h; h = h->next) if (h->takeable && !strcmp(h->connection, connection) && same_source(h, w, ask)) return h;
    return NULL;
}

static Held *make_held(const char *connection, const VaultWhere *where, const VaultAsk *ask) {
    Held *h = calloc(1, sizeof *h);
    if (!h) abort();
    h->connection = copy_text(connection);
    h->path = copy_text(ask->path);
    h->where = where_copy(where);
    h->kind = ask->kind;
    h->serial = ++serials;
    h->takeable = true;
    h->next = held;
    held = h;
    return h;
}

static bool closed(Result *r) {
    result_fail(r, BQL_CANCELLED, "The connection was closed while Vault was asked.");
    return false;
}

bool vault_hold(Session *s, const char *connection, const VaultAsk *ask, VaultLogin *login, uint64_t *share, bool *reused, Result *r) {
    *login = (VaultLogin){ 0 };
    *share = 0;
    *reused = false;
    VaultWhere where;
    vault_place(ask, &where);
    pthread_mutex_lock(&lock);
    // Whatever way the app ends, the leases are ended first.
    if (!registered) { registered = true; atexit(vault_end_all); }
    Held *h = NULL;
    for (;;) {
        // Somebody left before this began, or while it waited for its turn.
        if (vault_stopped(s) || over_for_good) {
            pthread_mutex_unlock(&lock);
            vault_place_free(&where);
            return closed(r);
        }
        h = find_held(connection, &where, ask);
        // Only a login with a lease is shared, so only for one of those is it worth waiting for somebody else.
        if (!h || !h->busy || (ask->kind != VAULT_DYNAMIC && !h->login.lease)) break;
        wait_done(100);
    }
    if (!h || h->busy) h = make_held(connection, &where, ask);
    h->busy = true;
    working++;

    bool fetched = false;
    VaultLogin fresh = { 0 };
    int64_t asked = 0;
    int what = h->login.user ? step(h->until - now(), h->login.duration, h->login.renewable) : FETCH;
    if (what == RENEW && !extend(h)) what = FETCH;
    if (what == FETCH && !h->gone) {
        pthread_mutex_unlock(&lock);
        asked = now();
        // What is held was chosen above to be what `ask` names, and only `ask` has the keys of a KV secret.
        fetched = vault_read_at(s, &h->where, ask, &fresh, r);
        pthread_mutex_lock(&lock);
        if (!fetched && h->login.user && h->until > now()) {
            // The one that is held still works, so a Vault that is away for a moment stops nobody.
            free(r->error);
            free(r->code);
            r->error = r->code = NULL;
            r->status = BQL_OK;
        }
    }
    h->busy = false;
    working--;

    if (h->gone) {
        // The app ended while Vault was asked.
        end_lease(&h->where, h->login.lease, h->path);
        end_lease(&h->where, fresh.lease, h->path);
        vault_forget(&fresh);
        held_free(h);
        pthread_cond_broadcast(&done);
        pthread_mutex_unlock(&lock);
        vault_place_free(&where);
        return r->error ? false : closed(r);
    }
    if (fetched) {
        // The one it takes the place of stays until the last session has moved off it.
        if (h->login.user) {
            h->takeable = false;
            h->over = true;
            settle(h);
            h = make_held(connection, &where, ask);
        }
        h->login = fresh;
        h->until = asked + (int64_t)fresh.duration * 1000;
        h->token = vault_token_stamp(&h->where);
        h->look = 0;
        h->refused = false;
    } else if (h->login.user && h->until <= now()) {
        // It is over, so Vault has removed the user and there is nothing left to end.
        vault_forget(&h->login);
    }
    vault_place_free(&where);

    bool gave = false;
    if (vault_stopped(s)) {
        // Nobody will use a login that was read for a session that is closing.
        if (fetched) h->unkept = true;
        closed(r);
    } else if (h->login.user) {
        copy_login(login, &h->login);
        *reused = !fetched;
        gave = true;
    }
    if (!h->login.user || !h->login.lease) {
        // Without a lease there is nothing to follow, and the next time reads what is in Vault then. Whoever still has a
        // share of a login that is over finds it gone.
        unlink_held(h);
        held_free(h);
    } else {
        if (gave) {
            h->shares++;
            h->unkept = false;
            *share = h->serial;
        } else {
            if (!h->shares) h->idle = now() + LINGER;
            settle(h);
        }
        if (!keeping) keeping = start(keep_main, NULL);
    }
    pthread_cond_broadcast(&done);
    pthread_mutex_unlock(&lock);
    return gave;
}

void vault_give(uint64_t share) {
    if (!share) return;
    pthread_mutex_lock(&lock);
    Held *h = by_serial(share);
    if (h && h->shares && !--h->shares) {
        h->idle = now() + LINGER;
        settle(h);
    }
    pthread_cond_broadcast(&done);
    pthread_mutex_unlock(&lock);
}

bool vault_over(uint64_t share) {
    if (!share) return false;
    pthread_mutex_lock(&lock);
    Held *h = by_serial(share);
    bool over = !h || h->over || h->until <= now();
    pthread_mutex_unlock(&lock);
    return over;
}

void vault_refused(uint64_t share) {
    pthread_mutex_lock(&lock);
    Held *h = share ? by_serial(share) : NULL;
    if (h) {
        h->takeable = false;
        h->over = true;
        settle(h);
    }
    pthread_mutex_unlock(&lock);
}

// Somebody disconnected, so the logins of this connection do not wait for a next session. One that a session still has a
// share of stays as it is.
void bql_vault_unkeep(const uint8_t *connection, size_t len) {
    char *id = copy_bytes(connection, len);
    pthread_mutex_lock(&lock);
    for (Held *h = held, *next; h; h = next) {
        next = h->next;
        if (strcmp(h->connection, id)) continue;
        h->unkept = true;
        settle(h);
    }
    pthread_cond_broadcast(&done);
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
    // The keeper looked away while this ran.
    pthread_cond_broadcast(&done);
    pthread_mutex_unlock(&lock);
}

void vault_end_for_good(void) {
    pthread_mutex_lock(&lock);
    over_for_good = true;
    pthread_mutex_unlock(&lock);
    vault_end_all();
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
    int64_t left = -1;
    for (Held *h = held; h; h = h->next) {
        // One that ends with its last session is not kept for anybody.
        if (!h->takeable || h->unkept || !h->login.user || strcmp(h->connection, id)) continue;
        left = h->until - now();
        break;
    }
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
