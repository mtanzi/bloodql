# VAULT-67 A sealed Vault, a busy one and a standby are told apart

**Steps.** Let Vault answer a read with the status 503, 429 and 307.

**Expected.** Each has a failure name of its own and a hint that says what to do. No redirect is followed.

**Why it exists.** All three were said as an answer that was not understood, although Vault states each of them clearly.

**Checked by.** `app/vault_tests.blood`, `app/reach.blood`
