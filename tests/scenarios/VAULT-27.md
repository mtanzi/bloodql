# VAULT-27 Closing, testing and removing a connection leave no database user behind

**Steps.** Open a Vault connection, test it, close it, open it again and remove it. Look in the database for its users.

**Expected.** The test has a user of its own, which is gone at once while the open one stays. After closing and removing, the users are gone.

**Why it exists.** A user that nobody needs is a way in that nobody watches.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
