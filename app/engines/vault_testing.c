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

// The engine, for asking from a session. The statement is the path, and its values are the address, the namespace, the
// token file, the number of the kind, the CA file, and the keys of the user and of the password. The answer is one row with the user and the password.

static bool vault_open(Session *s, Result *r) {
    (void)r;
    s->conn = s;
    return true;
}

// With an eighth value, the id of a connection, the login is the one that is held for it. See `lease.c`.
static void vault_run(Session *s, Request *q, Result *r) {
    const Statement *st = &q->list[0];
    bool complete = st->params == 7 || st->params == 8;
    for (uint32_t i = 0; complete && i < st->params; i++) complete = st->values[i] != NULL;
    if (!complete) {
        result_fail(r, BQL_ERROR, "The question for Vault was not complete.");
        free(r->code);
        r->code = copy_text("vault-answer");
        return;
    }
    VaultAsk ask = { .address = st->values[0], .namespace_ = st->values[1], .token_file = st->values[2], .path = st->sql, .kind = atoi(st->values[3]),
                     .cacert = st->values[4], .user_key = st->values[5], .password_key = st->values[6] };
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
