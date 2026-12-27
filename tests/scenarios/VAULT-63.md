# VAULT-63 Window 65 does not take the login of window 1

**Steps.** Open one connection in window 1 and in window 65, and leave it in window 65.

**Expected.** Window 1 goes on with its user.

**Why it exists.** Windows were counted modulo 64, so one released the login of another.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
