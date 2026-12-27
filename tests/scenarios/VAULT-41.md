# VAULT-41 The form shows the key names for KV and the CA certificate for every type

**Steps.** Choose Vault and each type in turn. Fill in the key names and the CA certificate, save and open the connection again.

**Expected.** Type offers Dynamic role, Static role and KV. Username key and Password key show for KV only. CA certificate shows for every type. All three come back, and a change of one starts the open connection again.

**Why it exists.** A field that does nothing for the chosen type only raises questions.

**Checked by.** `app/form.blood`
