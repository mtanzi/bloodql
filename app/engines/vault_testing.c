// Asks Vault from a session and answers with the user and the password, which the app never does. Only tests register
// it, so nothing of it is linked into the app.
#include "lease.h"
#include "pack.h"
#include "vault.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool vault_login(Session *s, const VaultAsk *ask, VaultLogin *login, Result *r) {
    VaultWhere where;
    vault_place(ask, &where);
    bool got = vault_read_at(s, &where, ask, login, r);
    vault_place_free(&where);
    return got;
}

// The engine, for asking from a session. The statement is what `vault_ask_of` reads. The answer is one row with the user
// and the password.

static bool vault_open(Session *s, Result *r) {
    (void)r;
    s->conn = s;
    return true;
}

// With an eighth value, the id of a connection, the login is the one that is held for it. See `lease.c`.
static void vault_run(Session *s, Request *q, Result *r) {
    const Statement *st = &q->list[0];
    VaultAsk ask;
    if (st->params > 8 || !vault_ask_of(st, &ask) || (st->params == 8 && !st->values[7])) {
        result_fail(r, BQL_ERROR, "The question for Vault was not complete.");
        free(r->code);
        r->code = copy_text("vault-answer");
        return;
    }
    VaultLogin login;
    if (st->params == 8) {
        // A session of this kind keeps its share until it is closed, as one of a database does.
        uint64_t share;
        bool reused;
        if (!vault_hold(s, st->values[7], &ask, &login, &share, &reused, r)) return;
        pthread_mutex_lock(&s->lock);
        uint64_t before = s->share;
        s->share = share;
        pthread_mutex_unlock(&s->lock);
        vault_give(before);
    } else if (!vault_login(s, &ask, &login, r)) return;
    r->secret = true;
    static const char *const names[] = { "user", "password", "lease", "duration", "renewable" };
    result_columns(r, 5);
    for (int i = 0; i < 5; i++) r->names[i] = copy_text(names[i]);
    char seconds[16];
    snprintf(seconds, sizeof seconds, "%u", login.duration);
    const char *values[] = { login.user, login.password, login.lease ? login.lease : "", seconds, login.renewable ? "true" : "false" };
    for (int i = 0; i < 5; i++) result_value(r, values[i], strlen(values[i]), false);
    r->rows = 1;
    vault_forget(&login);
}

static void vault_close(Session *s) { s->conn = NULL; }
static void vault_cancel(Session *s) { (void)s; }

static const Engine vault_engine = { vault_open, vault_run, vault_close, vault_cancel, .loader = NULL };

void bql_vault_testing(void) { engine_of_tests(&vault_engine); }
