# rLog

`rlog` is a cross-platform CLI and MCP tool written in Go for read-only remote log and health inspection over SSH. It runs on Linux, macOS, and Windows.

It exposes two modes that share one core engine and one set of guardrails:

- **CLI mode** (`rlog <command>`) runs in your terminal and in coding agents with shell access.
- **MCP server mode** (`rlog mcp`) runs over `stdio` for Model Context Protocol (MCP) clients.

## Install

Default `rlog` and `rlog add` use pure Go. You need the OpenSSH client (`ssh`) only when you set `use_system_ssh: true` on a host.

### Download a prebuilt binary

Download the binary for your OS from the [rLog Releases page](https://github.com/carlbasco/rLog/releases):

- **Windows:** Download `rlog-windows-amd64.exe` or `rlog-windows-arm64.exe`. Rename it to `rlog.exe` and move it to a folder such as `C:\tools`. Add that folder under **Environment Variables > User variables > Path**.
- **Linux:** Make the binary executable and move it onto `PATH`:
  ```bash
  chmod +x rlog-linux-amd64
  sudo mv rlog-linux-amd64 /usr/local/bin/rlog
  ```
- **macOS:** Remove the Gatekeeper quarantine attribute because the release binary is unsigned. Then make it executable and move it onto `PATH`:
  ```bash
  xattr -d com.apple.quarantine rlog-darwin-arm64
  chmod +x rlog-darwin-arm64
  sudo mv rlog-darwin-arm64 /usr/local/bin/rlog
  ```
  On Intel Macs, replace `rlog-darwin-arm64` with `rlog-darwin-amd64`.

### Build from source

Source builds require Go 1.26 or later.

On Linux and macOS, clone the repository and install the binary into `~/go/bin`:

```bash
git clone https://github.com/carlbasco/rLog.git
cd rLog
go install ./cmd/rlog
```

If `~/go/bin` is not on your `PATH`, add `export PATH="$HOME/go/bin:$PATH"` to `~/.bashrc` or `~/.zshrc`.

On Windows PowerShell, clone the repository and install `rlog.exe` into `%USERPROFILE%\go\bin`:

```powershell
git clone https://github.com/carlbasco/rLog.git
cd rLog
go install ./cmd/rlog
```

If `%USERPROFILE%\go\bin` is not on your `PATH`, add `%USERPROFILE%\go\bin` under **Environment Variables > User variables > Path** and open a new terminal.

Confirm that `rlog` works from any directory:

```bash
rlog --version
```

## Quick start

1. Add a server interactively. `rlog add` runs only in the CLI and is never exposed to MCP.

   For SSH key authentication (the default), run:

   ```bash
   rlog add
   ```

   `rlog add` generates `~/.ssh/rlog_ed25519` if it does not exist. It asks you to trust the host key fingerprint, installs the public key using your password once, verifies key-only login, and writes the host to `config.yaml`. The password is not saved.

   If a server blocks SSH keys, use the OS credential vault instead. On headless Linux or WSL without a D-Bus keyring daemon, use SSH keys because the vault backend requires D-Bus.

   ```bash
   rlog add --auth vault
   ```

   `rlog add --auth vault` saves the password in Windows Credential Manager, macOS Keychain, or Linux Secret Service. It writes `use_keyring: true` to `config.yaml`.

2. Run a read-only command against the new host:

   ```bash
   rlog hosts
   rlog ls prod-api /var/log/nginx
   rlog tail prod-api /var/log/nginx/error.log -n 50
   rlog grep prod-api /var/log/nginx/error.log "502" --json
   rlog status prod-api
   ```

3. Register `rlog` in your MCP client config if you use an MCP app. Restart the MCP client after you add or remove a host.

   ```json
   {
     "mcpServers": {
       "rlog": {
         "command": "rlog",
         "args": ["mcp"]
       }
     }
   }
   ```

   On Windows, replace `"rlog"` with the full path (for example `"C:\\tools\\rlog.exe"`) if `rlog.exe` is not on `PATH`.

## Configure hosts

`rlog` resolves `config.yaml` in this order:

1. The `--config <path>` flag.
2. The `RLOG_CONFIG` environment variable.
3. The OS user config directory (`~/.config/rlog/config.yaml` on Linux, `~/Library/Application Support/rlog/config.yaml` on macOS, or `%APPDATA%\rlog\config.yaml` on Windows).

Run `rlog config` to print the active path.

Follow these rules when you edit `config.yaml` (see [config.example.yaml](config.example.yaml) for a full template):

- **Do not store secrets in `config.yaml`.** Keep passwords, private keys, and passphrases out of the file.
- **Pass directory prefixes, not wildcards.** An entry such as `/var/log` allows every file and subdirectory under `/var/log`. `rlog` rejects entries that contain `*`.
- **Use profiles to avoid repetition.** Define shared fields (`hostname`, `port`, `user`, `key_path`, `use_agent`, `allowed_paths`, and `allowed_units`) once under `profiles`.
- **Expand `{host}` and `{user}` placeholders.** Both expand inside `allowed_paths`. `allowed_paths` falls back from the host, to the profile, to `defaults.allowed_paths`, and fails closed when unset everywhere.
- **Allow multiple users per host when they share paths.** Set `allowed_users` and pass `-u <user>` on the CLI or `user` in MCP. Use separate host entries when each user needs different `allowed_paths`.

This example maps two users on one server to separate log directories:

```yaml
profiles:
  shared-box:
    hostname: 10.0.1.20
    key_path: ~/.ssh/rlog_ed25519
    use_agent: true
    allowed_paths:
      - /var/{user}/logs
    allowed_units:
      - nginx.service

hosts:
  box-web: { profile: shared-box, user: web }
  box-billing: { profile: shared-box, user: billing }
```

## Commands and MCP tools

Global CLI flags apply to every command:

- `--config <path>` overrides `RLOG_CONFIG` and the default config path.
- `-u, --user <name>` selects a login user listed in the host `user` or `allowed_users`.
- `--json` writes structured JSON to `stdout`.
- `--timeout <duration>` overrides `cmd_timeout` (capped at the configured maximum).
- `--version` prints the build version.

CLI exit codes follow these values:

- `0` indicates success, including `grep` with zero matches.
- `1` indicates an SSH or runtime error.
- `2` indicates a config, policy, or flag error.

| CLI command | MCP tool | Purpose |
| --- | --- | --- |
| `rlog add [--auth ssh\|vault]` | — | Onboard a server and create or update `config.yaml` (CLI only) |
| `rlog remove <host>` | — | Remove a host and delete its OS vault entry if present (CLI only) |
| `rlog config` | — | Print the resolved `config.yaml` path (CLI only) |
| `rlog hosts` | `list_hosts` | List configured host aliases, users, allowed paths, and units |
| `rlog ls <host> [dir]` | `list_logs` | List files in an allowlisted remote log directory |
| `rlog tail <host> <path>` | `tail_log` | Read the last N lines of a log file |
| `rlog head <host> <path>` | `head_log` | Read the first N lines of a log file |
| `rlog read <host> <path> [--start N] [--end M]` | `read_log` | Read a bounded 1-indexed line range (`sed -n 's,ep;eq'`) |
| `rlog grep <host> <path> <pattern>` | `grep_log` | Search a log file (uses `zgrep` for `.gz` files) |
| `rlog journal <host> <unit>` | `read_journal` | Read `journalctl` output for an allowlisted systemd unit |
| `rlog status <host>` | `server_status` | Read `uptime`, `df -h -l`, and `free -h` |
| `rlog service <host> <unit>` | `service_status` | Read `systemctl status --no-pager --lines=0` for an allowlisted unit |
| `rlog mcp` | — | Start the MCP server over `stdio` |

## Security guardrails

`rlog` enforces these guardrails on both CLI and MCP requests:

- **Fixed read-only commands.** `rlog` never executes arbitrary shell strings. Every argument is POSIX single-quoted after a `--` option terminator.
- **Strict allowlists.** Requests accept only configured host aliases, absolute paths inside `allowed_paths`, and units listed in `allowed_units`. Root `/` and `..` segments are rejected.
- **Symlink escape protection.** `rlog` resolves remote paths with `realpath -e --` before reading, listing, or searching. MCP errors do not expose resolved target paths.
- **Hard resource limits.** Configurable caps bound `max_bytes`, `max_lines`, matches, context, and connect, handshake, and command timeouts. Output truncation aborts the remote call immediately.
- **Value-only secret redaction.** Patterns that define `(?P<prefix>...)` keep the key visible and mask only the value. Patterns without that group redact the whole match. URL paths and `#fragments` stay intact.
- **Key-based authentication and strict host verification.** `rlog` verifies host keys against `known_hosts`. It uses SSH keys and `ssh-agent` by default, or the OS vault when you opt in with `use_keyring: true`.
- **Sanitized MCP errors.** MCP tool errors omit local key paths, `known_hosts` paths, and internal IP addresses.
- **Opt-in audit logging.** Set `defaults.audit_log` in `config.yaml` to append one JSON line per call to a local file.

## Develop and test

Run the full local check suite before opening a pull request:

```bash
go test -race ./...
go vet ./...
golangci-lint run ./...
govulncheck ./...
```
