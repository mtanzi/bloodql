# VAULT-62 Quitting waits for a restore before it ends the leases

**Steps.** Restore into a new database with a file that fails after a few seconds, and quit at once.

**Expected.** The half-made database is dropped, and then the user is gone.

**Why it exists.** The leases were ended first, so the restore could not sign in to drop what it had made.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
