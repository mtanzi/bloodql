# VAULT-73 A token that ends soon is said before it does

**Steps.** Hold a login with a token that ends in 5 minutes, one that stands for good and one that has 20 minutes left.

**Expected.** BloodQL says how many minutes are left once there are 10 or fewer. It says nothing for a token that stands for good, and never renews the token.

**Why it exists.** Vault ends the leases of a token with the token, and nothing said that it was about to end.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
