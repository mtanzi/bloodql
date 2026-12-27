# VAULT-53 A reply with a vertical tab or a form feed does not end the app

**Steps.** Read answers that have these characters between their parts.

**Expected.** They give the login.

**Why it exists.** Two parts of the client did not agree on what is blank, and such an answer ended the app.

**Checked by.** `app/vault_tests.blood`
