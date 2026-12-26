# VAULT-43 KV version 1 and own key names sign in

**Steps.** With the lab up, connect with `kv1/shop`, and with `secret/data/shop-named` and `kv1/shop-named` with the keys `db_user` and `db_pass`.

**Expected.** Each session signs in to PostgreSQL 17 as the user in the secret.

**Why it exists.** Reading a secret right is not yet signing in with it.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
