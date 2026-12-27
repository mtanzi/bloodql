# VAULT-49 What an agent leads elsewhere does not sign in with Vault until the person chooses it again

**Steps.** Let an agent propose another port for a saved connection that signs in with Vault, for PostgreSQL, MySQL and ClickHouse. Test it as it opens, choose Vault again and test it, and save another proposal while the connection is open. Then propose a new name only.

**Expected.** The proposal opens with Sign in with set to Password and says why, and testing it asks nothing of Vault. After choosing Vault again the test asks Vault. Saved as proposed, the file and the open connection have no Vault sign-in. A new name alone keeps it.

**Why it exists.** The login from Vault went to the server that the agent had named.

**Checked by.** `app/form.blood`
