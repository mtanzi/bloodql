# VAULT-08 Address, namespace, CA file and token file follow Vault

**Steps.** Fill in where to ask from a connection that says nothing and from one that says everything.

**Expected.** `VAULT_AGENT_ADDR` comes before `VAULT_ADDR`, the namespace and the CA file come from `VAULT_NAMESPACE` and `VAULT_CACERT`, the token file is `.vault-token` in the home folder, and what the connection says comes first.

**Why it exists.** Whoever set up the `vault` program should not have to say it all again.

**Checked by.** `app/vault_tests.blood`
