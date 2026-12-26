# VAULT-34 A failure of Vault stops the test at the Vault step

**Steps.** Click Test connection with a wrong secret path, a bad address, a server that is not there, an untrusted certificate, a missing token file, a wrong and an expired token, a policy that does not allow the path, a secret without a login and an answer that is no secret.

**Expected.** Each stops at the Vault step with its own hint. Sign in is not tried and the database is not asked. No hint or message has a token in it.

**Why it exists.** A Vault failure that looks like a database failure sends a person to the wrong place.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`, and `app/reach.blood` for the steps and hints
