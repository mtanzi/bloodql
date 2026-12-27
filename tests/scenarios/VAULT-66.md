# VAULT-66 A refused login that had worked before is not blamed on the role

**Steps.** Sign in, then restore into a database that only its owner may connect to.

**Expected.** The message says that the login had been used before and to connect again, and nothing about the creation statements.

**Why it exists.** The refusal of a reused login blamed the role.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
