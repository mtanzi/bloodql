# VAULT-55 A lease is held, renewed and ended whatever the type of the secret says

**Steps.** Save the path of a dynamic role as a static role and as a KV secret. Sign in, sign in again near the end of the lease, and disconnect.

**Expected.** The lease is renewed for the same user, and the user is gone after disconnecting.

**Why it exists.** Such a lease was dropped, so every connect left a database user behind.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
