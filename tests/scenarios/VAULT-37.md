# VAULT-37 The lab has KV secrets of both versions, also with other key names

**Steps.** With the lab's Vault up, read `kv1/shop`, `secret/data/shop-named` and `kv1/shop-named`, and sign in to the lab's PostgreSQL 17 with what is in each.

**Expected.** Each holds a login that reads the shop, the last two under the keys `db_user` and `db_pass`.

**Why it exists.** A test of KV says nothing when the secret it reads is not what it is taken for.

**Checked by.** `tools/vault.py`
