# VAULT-57 Two tabs share a login, and a new one leaves the old one to whoever still uses it

**Steps.** Open two sessions on a dynamic role and begin a transaction in one. Make a third session read a new login. Then query the other two, and commit. Look for database users after all of it.

**Expected.** The old user stays while a session has it. The transaction goes on with it, the other session moves to the new one, and after the commit the old user is gone. No more users are left than there were.

**Why it exists.** A new login ended the old one at once, so other tabs lost their user in the middle of their work.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
