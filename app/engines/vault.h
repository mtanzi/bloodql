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
    // The CA file that Vault's certificate is checked against. Empty leaves `VAULT_CACERT`.
    const char *cacert;
    // The keys of a KV secret that hold the login. Empty is `username` and `password`. No other kind looks at them.
    const char *user_key, *password_key;
} VaultAsk;

typedef struct {
    char *user, *password;
    // Only a dynamic role comes with a lease. For the other kinds `lease` is null, `duration` zero and nothing is renewable.
    char *lease;
    // How many seconds the lease lasts from when it was given.
    uint32_t duration;
    bool renewable;
} VaultLogin;

// The settings of a connection as Blood packs them, see `VaultSettings.asked` in `connection.blood`: the path is the
// statement, and its values are the other settings in the order they have there. The one place that knows the order.
// `ask` points into the statement. False when a setting is missing.
bool vault_ask_of(const Statement *settings, VaultAsk *ask);

// Where to ask, with what a connection leaves open filled in.
typedef struct {
    char *address, *namespace_, *cacert, *token_file;
    // The connection named the CA file itself, so a message does not send anybody to `VAULT_CACERT`.
    bool own_ca;
} VaultWhere;

// Whether somebody stopped the work of this session or is closing it. `s` may be null.
bool vault_stopped(Session *s);
// Clears all of it from memory.
void vault_forget(VaultLogin *login);

// The same in two steps, for whoever has to ask the same Vault again later.
void vault_place(const VaultAsk *ask, VaultWhere *where);
void vault_place_free(VaultWhere *where);
// `ask` gives the path, the kind and the keys. Where to ask comes from `where` alone. It gives up after a while. On
// failure `r` says why, `login` stays empty and `r->code` is one of `vault-address`, `vault-unreachable`,
// `vault-certificate`, `vault-token-file`, `vault-token`, `vault-path`, `vault-denied`, `vault-no-login`,
// `vault-sealed`, `vault-busy`, `vault-server`, `vault-redirect`, `vault-type` and `vault-answer`. For a KV secret without a login,
// `r->hint` names the key that was not found. `s` is only looked at to notice that somebody stopped the work, and may
// be null. The connection to Vault never takes the SSH tunnel or the proxy of a database.
bool vault_read_at(Session *s, const VaultWhere *where, const VaultAsk *ask, VaultLogin *login, Result *r);
// Asks for `increment` more seconds. 1 when the lease was extended, to `granted` seconds from now, which can be fewer.
// 0 when Vault could not be asked, so a later try can work, and -1 when Vault will not.
int vault_renew(const VaultWhere *where, const char *lease, uint32_t increment, uint32_t *granted, bool *renewable);
// Ends the lease, which makes Vault remove the user. 1 when it did, -1 when Vault will not, and 0 when that is not
// known to have happened.
int vault_revoke(const VaultWhere *where, const char *lease);
// How many seconds the token still has, where 0 is for good. The token is not renewed. 1 when Vault said, -1 when it will
// not, as with a policy that does not allow the question, and 0 when it could not be asked.
int vault_token_left(const VaultWhere *where, uint32_t *seconds);
// Changes whenever the token file does, and is 0 without one.
uint64_t vault_token_stamp(const VaultWhere *where);
