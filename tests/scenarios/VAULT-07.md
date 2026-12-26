# VAULT-07 An answer that is not understood never gives a login

**Steps.** Read answers that are no JSON, cut short, nested without end, too long, without a user or password, or with an empty one, and every status that Vault can answer with.

**Expected.** Each has a name of its own kind of failure, and none gives a user or a password.

**Why it exists.** An empty password must never be sent to a database as if Vault had given it.

**Checked by.** `app/vault_tests.blood`
