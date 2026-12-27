# VAULT-40 The CA certificate and the key names are saved, and older connections load as before

**Steps.** Load connections saved with `vault_type = "kv"` and `vault_type = "kv-v1"` and save them again. Save one with KV, a CA certificate and both key names, and load it.

**Expected.** Both old ones are KV and are written as `kv`, so the first is written as it was. The new one comes back the same.

**Why it exists.** The two KV types became one, and saved connections must not change their meaning.

**Checked by.** `app/connection.blood`
