# VAULT-15 A login that could not be read is not held

**Steps.** Ask a Vault that is not there, then let the connection go and quit.

**Expected.** Nothing is held, nothing comes with the failure, and letting go and quitting do nothing.

**Why it exists.** A half-made entry would be renewed or ended for nothing.

**Checked by.** `app/vault_lease_tests.blood`
