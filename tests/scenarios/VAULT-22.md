# VAULT-22 No token and no password is in a saved file

**Steps.** Save a Vault connection and the settings, use its login, leave it and quit. Search the settings folder and everything that was printed.

**Expected.** No token and no password anywhere.

**Why it exists.** What is on disk is in backups and copies for years.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
