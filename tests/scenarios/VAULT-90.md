# VAULT-90 A connection closed for being idle gives its share back

**Steps.** Sign in with Vault on a connection that is closed after a second without use, and wait.

**Expected.** The database user is gone. The next request signs in again.

**Why it exists.** A tab left open overnight kept its database user alive with no connection to use it.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
