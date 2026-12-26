// The logins from Vault that are in use, at most one for each connection. They are only ever in memory. A login of a
// dynamic role is renewed before its lease ends, and its lease is ended when nobody needs it any more, so that Vault
// removes the database user. Static roles and KV secrets have no lease, so they are read every time and never held.
//
// Holding is by connection and by window. Every function may be called from any thread.
#pragma once
#include "vault.h"

// Gives the login of this connection, for the window that asks. The held one while it has time left, the same one after
// renewing when it does not, and otherwise a new one. Waits for Vault, so never call it from the thread of a window.
// `s` and `r` are as for `vault_login`. To leave no user behind when disconnecting, close that session first and let go
// with `bql_vault_release` after it.
bool vault_hold(Session *s, const char *connection, const VaultAsk *ask, uint32_t window, VaultLogin *login, Result *r);
// For when the app ends. Ends every lease and waits for Vault for a few seconds at most. It also runs by itself when the
// process exits, but not when another program takes its place.
void vault_end_all(void);
