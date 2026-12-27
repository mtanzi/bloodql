# VAULT-14 The answer says whether there is a lease, whatever the type says

**Steps.** Read answers of a dynamic role, a static role and a KV secret, with and without a lease id and a time.

**Expected.** An answer with both has a lease, whatever the type of the secret says. One without an id or a time has none, which is how Vault answers for a static role and a KV secret.

**Why it exists.** A static user or a secret must never be renewed or ended.

**Checked by.** `app/vault_lease_tests.blood`
