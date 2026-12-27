// The real `lease.c` with a scripted Vault in the place of `vault.c`, so that who waits, who is told and which lease is
// ended is tried without a server. `tools/vault_held.py` builds it and runs one scenario in each process.
#include "lease.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

void bql_vault_later(uint64_t seconds);
int64_t bql_vault_complaint(uint8_t *out, size_t room);
void bql_vault_unkeep(const uint8_t *connection, size_t len);

// How long reading and renewing take before they fail, how long a look at the token file takes, and what else it says.
static _Atomic int hang, slow_file, refuses_renewal, renewal_away, revoke_says = 1, token_seconds, token_file = 1;
static _Atomic int reads, renewals, revokes;
static uint32_t lasts = 60;

char *copy_text(const char *t) { return strdup(t); }
char *copy_bytes(const uint8_t *p, size_t n) { return strndup((const char *)p, n); }
void secret_wipe(char *t) { free(t); }
void session_wake(void) {}
void result_fail(Result *r, uint32_t status, const char *message) { r->status = status; free(r->error); r->error = strdup(message); }
bool vault_stopped(Session *s) { (void)s; return false; }
void vault_forget(VaultLogin *l) { free(l->user); free(l->password); free(l->lease); *l = (VaultLogin){ 0 }; }
void vault_place(const VaultAsk *a, VaultWhere *w) { *w = (VaultWhere){ strdup(a->address), strdup(""), strdup(""), strdup("token"), false }; }
void vault_place_free(VaultWhere *w) { free(w->address); free(w->namespace_); free(w->cacert); free(w->token_file); }
bool vault_read_at(Session *s, const VaultWhere *w, const VaultAsk *a, VaultLogin *login, Result *r) {
    (void)s; (void)w; (void)a;
    int n = ++reads;
    if (hang) {
        usleep(hang * 1000);
        result_fail(r, BQL_LOST, "Vault took too long to answer.");
        r->code = strdup("vault-unreachable");
        return false;
    }
    char name[32];
    snprintf(name, sizeof name, "user-%d", n);
    *login = (VaultLogin){ strdup(name), strdup("made-up"), strdup(name), lasts, true };
    return true;
}
int vault_renew(const VaultWhere *w, const char *lease, uint32_t increment, uint32_t *granted, bool *renewable) {
    (void)w; (void)lease;
    renewals++;
    if (hang) usleep(hang * 1000);
    if (hang || renewal_away) return 0;
    if (refuses_renewal) return -1;
    *granted = increment;
    *renewable = true;
    return 1;
}
int vault_revoke(const VaultWhere *w, const char *lease) { (void)w; (void)lease; revokes++; return revoke_says; }
int vault_token_left(const VaultWhere *w, uint32_t *seconds) { (void)w; *seconds = (uint32_t)token_seconds; return 1; }
uint64_t vault_token_stamp(const VaultWhere *w) { (void)w; if (slow_file) usleep(slow_file * 1000); return (uint64_t)token_file; }

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void pause_ms(int ms) { usleep(ms * 1000); }

typedef struct {
    const char *connection;
    uint64_t share;
    bool got;
    char user[32], code[32];
    double took;
} Tab;

static void *open_tab(void *arg) {
    Tab *t = arg;
    VaultAsk ask = { .address = "there", .path = "database/creds/shop", .kind = VAULT_DYNAMIC };
    VaultLogin login;
    bool reused;
    Result r = { 0 };
    double began = now();
    t->got = vault_hold(NULL, t->connection, &ask, &login, &t->share, &reused, &r);
    t->took = now() - began;
    if (t->got) snprintf(t->user, sizeof t->user, "%s", login.user);
    if (r.code) snprintf(t->code, sizeof t->code, "%s", r.code);
    vault_forget(&login);
    free(r.error);
    free(r.code);
    free(r.hint);
    return NULL;
}

static Tab tab(const char *connection) {
    Tab t = { .connection = connection };
    open_tab(&t);
    return t;
}

static const char *heard(void) {
    static char said[2000];
    int64_t n = bql_vault_complaint((uint8_t *)said, sizeof said - 1);
    said[n] = 0;
    return said;
}

static int failed;
static void check(const char *id, const char *title, bool good) {
    printf("%s %s %s\n", id, good ? "pass" : "FAIL", title);
    failed += !good;
}

// Six tabs open at once while Vault says nothing. `all` is whether each of them has to get the login of `held`.
static void six(const char *id, const char *title, const char *held, bool all) {
    Tab tabs[6];
    pthread_t threads[6];
    int before = reads + renewals;
    hang = 1000;
    for (int i = 0; i < 6; i++) { tabs[i] = (Tab){ .connection = "shop" }; pthread_create(&threads[i], NULL, open_tab, &tabs[i]); }
    bool good = true;
    double longest = 0;
    for (int i = 0; i < 6; i++) {
        pthread_join(threads[i], NULL);
        good = good && (all ? tabs[i].got && !strcmp(tabs[i].user, held) : !tabs[i].got && !strcmp(tabs[i].code, "vault-unreachable"));
        if (tabs[i].took > longest) longest = tabs[i].took;
    }
    check(id, title, good && longest < 1.8 && reads + renewals - before == 1);
    if (failed) printf("    longest %.1f s, %d asked of Vault\n", longest, reads + renewals - before);
}

int main(int argc, char **argv) {
    const char *what = argc > 1 ? argv[1] : "";
    if (!strcmp(what, "held")) {
        Tab first = tab("shop");
        bql_vault_later(45);
        six("VAULT-83", "With a held login, a Vault that says nothing is waited for once and all go on with it", first.user, true);
        Tab next = tab("shop");
        check("VAULT-84", "Until it is time to ask again, the held login is given at once", next.got && next.took < 0.2 && reads + renewals == 2);
        bql_vault_later(6);
        Tab asking = { .connection = "shop" };
        pthread_t thread;
        pthread_create(&thread, NULL, open_tab, &asking);
        pause_ms(200);
        Tab beside = tab("shop");
        pthread_join(thread, NULL);
        check("VAULT-84", "While Vault is asked again, the others do not wait for it", beside.got && beside.took < 0.2 && asking.got);
    } else if (!strcmp(what, "none")) {
        six("VAULT-85", "With nothing held, one failure of Vault is told to all who waited for it", "", false);
    } else if (!strcmp(what, "shares")) {
        lasts = 3600;
        Tab one = tab("shop"), two = tab("shop"), other = tab("other");
        check("VAULT-86", "Two tabs share one login and another connection has its own", !strcmp(one.user, two.user) && strcmp(one.user, other.user) && reads == 2);
        vault_give(one.share);
        bql_vault_later(6);
        pause_ms(300);
        check("VAULT-86", "A lease stays while one share is out", revokes == 0);
        vault_give(two.share);
        bql_vault_later(6);
        pause_ms(300);
        check("VAULT-86", "It is ended once after the last share is back", revokes == 1);
        bql_vault_unkeep((const uint8_t *)"other", 5);
        pause_ms(100);
        bool stays = revokes == 1;
        vault_give(other.share);
        pause_ms(300);
        vault_end_all();
        check("VAULT-86", "After a disconnect it is ended with its last share, and none twice", stays && revokes == 2);
    } else if (!strcmp(what, "complaints")) {
        lasts = 3600;
        revoke_says = -1;
        int said = 0;
        for (int i = 0; i < 3; i++) {
            Tab one = tab("shop");
            bql_vault_unkeep((const uint8_t *)"shop", 4);
            vault_give(one.share);
            pause_ms(200);
            said += strstr(heard(), "did not take back") != NULL;
        }
        check("VAULT-87", "A token that may not end leases is said to be refused once", revokes == 3 && said == 1);
        token_file = 2;
        token_seconds = 300;
        Tab one = tab("shop"), two = tab("other");
        pause_ms(300);
        bql_vault_unkeep((const uint8_t *)"shop", 4);
        vault_give(one.share);
        pause_ms(300);
        const char *all = heard();
        check("VAULT-87", "A message of one kind does not take the place of another, and a new token is said anew",
              strstr(all, "token ends in 5 minutes") && strstr(all, "did not take back"));
        revoke_says = 0;
        said = 0;
        bql_vault_unkeep((const uint8_t *)"other", 5);
        vault_give(two.share);
        pause_ms(300);
        said += strstr(heard(), "did not take back") != NULL;
        check("VAULT-87", "A lease that Vault could not be asked to end is said each time", said == 1);
    } else if (!strcmp(what, "renewal")) {
        Tab one = tab("shop");
        renewal_away = 1;
        bql_vault_later(45);
        pause_ms(300);
        Tab two = tab("shop");
        check("VAULT-88", "A renewal that could not be asked leaves the held login in use", renewals == 1 && reads == 1 && !strcmp(two.user, one.user) && !*heard());
        bql_vault_later(20);
        Tab three = tab("shop");
        check("VAULT-88", "Once it has run out a new login is read", three.got && strcmp(three.user, one.user));
        renewal_away = 0;
        refuses_renewal = 1;
        bql_vault_later(45);
        pause_ms(300);
        bool once = strstr(heard(), "would not renew") != NULL;
        bql_vault_later(1);
        pause_ms(300);
        Tab four = tab("shop");
        check("VAULT-88", "A refused renewal is said once and gives way to a new login", once && !*heard() && four.got && strcmp(four.user, three.user));
    } else if (!strcmp(what, "file")) {
        Tab one = tab("shop");
        slow_file = 2000;
        bql_vault_later(2);
        pause_ms(300);
        double began = now();
        heard();
        bool over = vault_over(one.share);
        check("VAULT-89", "A token file that hangs holds up neither the window nor another session", !over && now() - began < 0.5);
    }
    fflush(stdout);
    // Without the end of every lease, which some scenarios have left hanging.
    _exit(failed ? 1 : 0);
}
