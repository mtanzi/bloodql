# VAULT-94 What an agent asks is only for its owner

**Steps.** Let an agent propose a connection while a window is open, and answer a question.

**Expected.** The file of the question and the file of the answer have the mode 0600.

**Why it exists.** They name where Vault is and were readable by everybody the folder let in.

**Checked by.** `tools/vault_safety.py` and `app/requests.blood`
