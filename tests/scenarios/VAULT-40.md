# VAULT-40 The CA certificate and the key names are saved, and older connections load as before

**Steps.** Load a connection saved with `vault_type = "kv"` and save it again. Save one with KV version 1, a CA certificate and both key names, and load it.

**Expected.** The old one is KV version 2 and is written as it was. The new one comes back the same. A version 1 secret is written as `kv-v1`.

**Why it exists.** The KV type was renamed, and saved connections must not change their meaning.

**Checked by.** `app/connection.blood`
