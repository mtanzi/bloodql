# VAULT-59 ClickHouse signs in again as well

**Steps.** Sign in to ClickHouse with a login that has a lease, move the clock past it and query again.

**Expected.** The second query is sent with the new login.

**Why it exists.** ClickHouse sends the login with every request, so it failed as soon as the old one was gone.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
