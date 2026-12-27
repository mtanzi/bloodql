# VAULT-58 A session that outlives its login signs in again

**Steps.** Sign in with a login that lasts at most 16 seconds, and query with the same session after 18.

**Expected.** The query works, with a new user. After closing, that one is gone too.

**Why it exists.** An open session never got a new login, so it failed with permission errors until somebody reconnected.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
