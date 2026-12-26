# VAULT-23 Two connects to a dynamic role are two users, and both work

**Steps.** Open a Vault connection with a dynamic role, read a table, open another tab, and close the connection. Open it again and read the table.

**Expected.** Both connects work, each with a user of its own that the window knows. The tab uses the same user as the window. The connection has no user, and both users are gone after closing.

**Why it exists.** The user name of a dynamic role changes every time, so nothing may depend on it staying.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
