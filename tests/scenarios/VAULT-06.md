# VAULT-06 A wrong path or token is refused by name

**Steps.** With the lab up, ask for roles, secrets and engines that are not there, with a wrong token, and with a type that does not fit the path.

**Expected.** A path with nothing at it is `vault-path`, a wrong token `vault-token`, a secret without a login `vault-no-login` and an answer of another shape `vault-answer`. No failure gives a user or a password or repeats the token.

**Why it exists.** A person can only mend what they are told apart.

**Checked by.** `app/vault_tests.blood`
