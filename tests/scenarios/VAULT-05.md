# VAULT-05 Each kind of secret gives its user and password

**Steps.** With the lab up, ask for `database/creds/shop-reader` twice, `database/static-creds/shop-static` and `secret/data/shop`, with the token in a file. Sign in to the lab's PostgreSQL with each new user and with the static one.

**Expected.** Every read gives a user and a password. The two new users differ and each signs in, a wrong password is refused, the static user signs in, and the KV secret gives the login that is written in it.

**Why it exists.** A login that was read wrong only shows when the database refuses it.

**Checked by.** `app/vault_tests.blood`
