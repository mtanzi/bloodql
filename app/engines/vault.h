// Reads the login of a database from HashiCorp Vault, over its HTTP API.
#pragma once
#include "engine.h"

// The kinds of secret, in the order of `VaultSecret` in `connection.blood`.
enum { VAULT_DYNAMIC = 0, VAULT_STATIC = 1, VAULT_KV = 2 };

typedef struct {
    // What the connection says. An empty address, namespace or token file is filled in the way Vault's own tools do it.
    const char *address, *namespace_, *token_file;
    // The path in Vault's API, such as `database/creds/shop` or `secret/data/shop`.
    const char *path;
    int kind;
} VaultAsk;

typedef struct {
    char *user, *password;
} VaultLogin;

// Reads the login, and gives up after a while. On failure `r` says why, `login` stays empty and `r->code` is one of
// `vault-address`, `vault-unreachable`, `vault-certificate`, `vault-token-file`, `vault-token`, `vault-path`,
// `vault-denied`, `vault-no-login` and `vault-answer`. `s` is only looked at to notice that somebody stopped the work,
// and may be null. The connection to Vault never takes the SSH tunnel or the proxy of a database.
bool vault_login(Session *s, const VaultAsk *ask, VaultLogin *login, Result *r);
// Clears both from memory.
void vault_forget(VaultLogin *login);
