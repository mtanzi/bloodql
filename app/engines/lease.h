// The logins from Vault that are in use. They are only ever in memory. A login that comes with a lease, as that of a
// dynamic role does, is shared by the sessions of its connection, each of which has a share of it. It is renewed before
// its lease ends, and its lease is ended shortly after the last share was given back, so that Vault removes the database
// user. One that another took the place of stays until the last session has moved off it. One without a lease, as of
// static roles and KV secrets, is read every time and never held.
//
// Every function may be called from any thread, but never with the lock of a session held.
#pragma once
#include "vault.h"

// Gives the login of this connection. The held one while it has time left, the same one after renewing when it does not,
// and otherwise a new one. `share` is what the caller gives back with `vault_give`, or 0 when nothing is held, and
// `reused` says that the login is not one that was read just now. Waits for Vault, so never call it from the thread of a
// window. `s` and `r` are as for `vault_read_at`.
bool vault_hold(Session *s, const char *connection, const VaultAsk *ask, VaultLogin *login, uint64_t *share, bool *reused, Result *r);
// Gives a share back. Nothing for 0.
void vault_give(uint64_t share);
// Whether the login of this share is over or another one took its place, so that its session has to sign in again.
bool vault_over(uint64_t share);
// The database refused the login of this share, so nobody gets it any more.
void vault_refused(uint64_t share);
// For when the app ends. Ends every lease and waits for Vault for a few seconds at most. It also runs by itself when the
// process exits, but not when another program takes its place.
void vault_end_all(void);
// The same when the process is ending, so that no session gets a login after it.
void vault_end_for_good(void);

// Ends a lease that nobody will use, without waiting for Vault.
void vault_end_lease(const VaultWhere *where, const char *lease, const char *path);

// For an answer that nobody waits for any more. From `begin` to `end`, quitting waits for it as it does for a lease
// that is being ended.
void vault_late_begin(void);
void vault_late_end(void);
// Keeps to say that a user of this secret may remain, because the answer with its lease never came.
void vault_lost(const char *path);
// What `vault_revoke` answered for a lease of this secret. Keeps to say what did not end, and a refusal once per token.
void vault_unrevoked(const VaultWhere *where, const char *path, int how);
