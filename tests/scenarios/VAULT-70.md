# VAULT-70 A user that Vault made gets no grant

**Steps.** Open a table that the dynamic role may not read.

**Expected.** No grant is offered. The hint names the creation statements of the Vault role. A static role and a KV secret keep the grant.

**Why it exists.** The offered grant was for a user that Vault removes with its lease.

**Checked by.** `app/denied.blood`
