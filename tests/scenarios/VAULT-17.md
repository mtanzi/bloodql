# VAULT-17 A session keeps working past the lease

**Steps.** Sign in to the lab's PostgreSQL with a login that lasts 6 seconds and at most 16. Keep a session of the login open. Query after 8 seconds and again after 18.

**Expected.** After 8 seconds the same session and a new one work, with the same user. After 18 the user is gone, and the next request gets a new one that works.

**Why it exists.** A session must not die because the first lease was short.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
