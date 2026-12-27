# Connect an agent

Open Agents in the app, choose your agent and press "Add it for me". It shows the lines first, changes nothing else in that file, and can be undone.

Or run one of these.

```sh
claude mcp add --scope user bloodql -- bloodql mcp
codex mcp add bloodql -- bloodql mcp
```

On a Mac the program is inside the app, so write `/Applications/BloodQL.app/Contents/MacOS/BloodQL` in place of the last `bloodql`.

Then ask it to add a connection. BloodQL opens the filled in form, and you type the password and save. Sign in with Vault and its settings are yours alone. An agent cannot set or read them, since BloodQL sends your Vault token to the address in them. Write the address of Vault in the connection, since `bloodql mcp` takes none from `VAULT_ADDR` or `VAULT_AGENT_ADDR`, and no namespace or CA file from `VAULT_NAMESPACE` or `VAULT_CACERT`. The environment that starts `bloodql mcp` is trusted all the same. `BLOODQL_HOME`, `XDG_CONFIG_HOME` and `HOME` in it say which settings are read, and `SSL_CERT_FILE` and `SSL_CERT_DIR` which certificates are trusted.

## You decide what it may do

Every new connection is closed to agents until you open it under Agents. You choose for each connection whether they stay out, only read, or may also change things after asking you. When one wants a change, you see the SQL and how many rows it touches, and it waits for your yes.

## Agents that need an address

```sh
bloodql mcp --http
```

It listens on this computer only, at `http://127.0.0.1:7717/mcp`, and says what to enter. The token is in `agents.token` in the config folder. Another port goes behind `--port`.
