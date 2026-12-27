# VAULT-61 A second connection's login goes with the compare, copy or move

**Steps.** Open a connection, then compare with, copy to and move to another one, and close each.

**Expected.** The user of the other connection is gone after each. The one of the open connection stays.

**Why it exists.** Only the login of the window's own connection was ever given back.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
