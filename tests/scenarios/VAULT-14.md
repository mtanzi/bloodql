# VAULT-14 Only the answer of a dynamic role has a lease

**Steps.** Read answers of a dynamic role, a static role and a KV secret, with and without a lease id and a time.

**Expected.** Only a dynamic role with both has a lease. Static and KV never have one, whatever stands beside their values.

**Why it exists.** A static user or a secret must never be renewed or ended.

**Checked by.** `app/vault_lease_tests.blood`
