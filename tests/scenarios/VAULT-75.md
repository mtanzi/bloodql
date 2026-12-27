# VAULT-75 A type from a newer version is kept, and nothing is read with it

**Steps.** Load a connection with a `vault_type` that is not known, save it, and connect.

**Expected.** The file has the same text again. Connecting says that the connection was made by a newer version, and Vault is not asked.

**Why it exists.** The type was read as a dynamic role and written back as one, so the next save lost it.

**Checked by.** `app/connection.blood`, `app/vault_tests.blood`
