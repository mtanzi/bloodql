# VAULT-92 A password that a service file cannot carry stops a backup

**Steps.** Sign in with a password from Vault that has a line break, ends in a blank or is over 900 bytes, then back up and restore.

**Expected.** Both are refused with the reason, and `pg_dump` is not run.

**Why it exists.** Such a password went to `pg_dump` in its environment, which others on the computer can read.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
