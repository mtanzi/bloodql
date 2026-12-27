# VAULT-68 What to try after a refused login is said once, from the code

**Steps.** Sign in with a login that the database refuses, and test the connection.

**Expected.** The engine says only what happened. The app adds what to try once, from the code of the failure, and Test connection shows it on a line of its own.

**Why it exists.** The advice was written in the engine and in the app, and was taken out again by comparing the text.

**Checked by.** `app/reach.blood`, `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
