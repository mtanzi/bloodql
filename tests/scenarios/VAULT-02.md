# VAULT-02 Each kind of secret gives a login that works

**Steps.** With the lab up, read `database/creds/shop-reader` twice, `database/static-creds/shop-static` and `secret/data/shop`, and sign in to the lab's PostgreSQL with each. Sign in with a wrong password too. Revoke the lease of one new user.

**Expected.** Every login reads the shop. The two new users have different names and a lease of one minute. The wrong password and the revoked user are refused.

**Why it exists.** A client, lease renewal and a user name that changes can only be tested against logins that really work.

**Checked by.** `tools/vault.py`
