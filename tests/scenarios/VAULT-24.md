# VAULT-24 A saved Vault connection has no user, password or token

**Steps.** Fill in a new connection with a user and a password, switch to Vault, save it, read a table, close it and quit. Search the settings folder and everything that was printed. Read a file that names a user by hand.

**Expected.** No user, password or token is saved or printed, and the user of a hand-written file is not used.

**Why it exists.** A user that is out of sight must not stay behind, and what is on disk is in backups for years.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
