# CONN-33 The form asks how to sign in

**Steps.** On the Server tab, choose Password, Command and Vault in turn and type in each. Save with Vault and no secret path. Open saved connections of each kind again. Do the same with a SQLite file.

**Expected.** Password shows the user and the password, Command the user and the command, and Vault the secret path, its type, the address, the namespace and the token file. A saved connection opens on its own choice with what it had. Switching keeps what was typed for the others, except that leaving Command drops the command, since the command is what makes it Command. A password that is out of sight is not kept. Vault without a secret path is not saved. SQLite has no switch.

**Why it exists.** The command for a password was on another tab than the password it replaces, and Vault needs its own fields.

**Checked by.** `app/form.blood`
