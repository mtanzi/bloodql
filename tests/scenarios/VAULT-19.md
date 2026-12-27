# VAULT-19 Disconnecting, changing and removing a connection take the database user away

**Steps.** Hold one connection in two windows and leave one, then the other. Change what a connection reads, remove it, leave one the way the window does, leave one while Vault is still being asked, leave and quit before an answer that brings a login is there, and quit.

**Expected.** The user stays while a window holds it, and after each of the other steps `pg_roles` no longer has it, also when the login came after nobody waited for it.

**Why it exists.** Users that are left behind pile up on the server. A login whose answer came after the app had given up was never ended.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
