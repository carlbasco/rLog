# rLog (`rlog`)

A single, cross-platform Go binary (Linux, macOS, Windows) for **read-only remote log and health inspection over SSH**.

It provides two modes backed by the same core engine and guardrails:
- **CLI mode** (`rlog <subcommand>`) for terminal use and coding agents with shell access.
- **MCP server mode** (`rlog mcp`) over `stdio` for MCP-compatible AI apps.

## Installation

**Note:** OpenSSH client (`ssh`) is only needed if you use `use_system_ssh: true` or manual setup in [SSH_SETUP.md](SSH_SETUP.md). Default `rlog` and `rlog add` are pure Go.

### Option 1: Download prebuilt binary (no Go required)

Download the binary for your OS from the [Releases](https://github.com/carlbasco/rLog/releases) page:

- **Windows:** Download `rlog-windows-amd64.exe` (or `arm64`), rename it to `rlog.exe`, move it to a folder on `PATH` (e.g. `C:\tools`), and add that folder under **Environment Variables -> User variables -> Path**.
- **Linux:**
  ```bash
  chmod +x rlog-linux-amd64
  sudo mv rlog-linux-amd64 /usr/local/bin/rlog
  ```
- **macOS:**
  ```bash
  chmod +x rlog-darwin-arm64   # or rlog-darwin-amd64 for Intel
  xattr -d com.apple.quarantine rlog-darwin-arm64   # unsigned binary
  sudo mv rlog-darwin-arm64 /usr/local/bin/rlog
  ```

### Option 2: Build from source (requires Go 1.26+)

#### Linux / macOS
```bash
git clone https://github.com/carlbasco/rLog.git
cd rLog
go install ./cmd/rlog
```
This installs `rlog` to `~/go/bin`. If not already on `PATH`, add `export PATH="$HOME/go/bin:$PATH"` to `~/.bashrc` or `~/.zshrc`.

#### Windows (PowerShell)
```powershell
git clone https://github.com/carlbasco/rLog.git
cd rLog
go install ./cmd/rlog
```
This installs `rlog.exe` to `%USERPROFILE%\go\bin`. If not already on `PATH`, add `%USERPROFILE%\go\bin` under **Environment Variables -> User variables -> Path** and open a new terminal.

Verify from any directory:
```bash
rlog --help
```

## Quick Start

1. **Add a server interactively** (CLI-only, never exposed to MCP):
   ```bash
   # Default: generates ~/.ssh/rlog_ed25519 if missing, asks you to trust the host key,
   # installs the public key using your password once (never saved), verifies key-only
   # login, and writes the host to config.yaml.
   rlog add

   # Optional: store password in OS vault (Windows Credential Manager / macOS Keychain / Linux Secret Service)
   # Note: on headless Linux/WSL without a D-Bus keyring daemon, use SSH keys (default) instead.
   rlog add --auth vault
   ```
   Or create a starter config manually with `rlog init`. (Restart your MCP client after adding/removing hosts.)

   Config lookup order (always outside your project workspace unless overridden):
   1. `--config <path>`
   2. `RLOG_CONFIG` environment variable
   3. OS user config dir (`~/.config/rlog/config.yaml` on Linux, `~/Library/Application Support/rlog/config.yaml` on macOS, `%APPDATA%\rlog\config.yaml` on Windows)

   See [config.example.yaml](config.example.yaml) for reusable `profiles:`, `allowed_users:`, and `use_keyring: true`, and [SSH_SETUP.md](SSH_SETUP.md) for manual SSH key setup and server hardening.

### Configuration Highlights

- **Multiple `allowed_paths`:** Pass them comma-separated during `rlog add` (e.g. `/var/log/nginx,/srv/api/logs`), or list them in YAML under `allowed_paths:`.
- **Recursive prefixes (no `*` wildcard needed):** An entry like `/var/log` automatically covers all files and subdirectories beneath it (e.g. `/var/log/syslog`, `/var/log/nginx/error.log`). Do **not** write `/var/log/*` — `rlog` treats paths literally.
- **Priority & placeholders:** `allowed_paths` falls back from host -> profile -> `defaults.allowed_paths` (fail closed if unset everywhere). Both `{host}` and `{user}` expand inside `allowed_paths`:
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
    box-web:     { profile: shared-box, user: web }     # -> /var/web/logs
    box-billing: { profile: shared-box, user: billing } # -> /var/billing/logs
  ```

2. **Run CLI commands:**
   ```bash
   rlog hosts
   rlog ls prod-api /var/log/nginx
   rlog tail prod-api /var/log/nginx/error.log -n 50
   rlog tail prod-api /var/log/nginx/error.log --user appuser
   rlog grep prod-api /var/log/nginx/error.log "502" --json
   rlog journal prod-api nginx.service -n 100
   rlog status prod-api
   rlog service prod-api nginx.service
   ```
3. **Register as an MCP server** (optional):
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
   On Windows, use the full path (for example `"C:\\tools\\rlog.exe"`) if `rlog.exe` is not on your `PATH`.

## CLI Commands & MCP Tools

Global CLI flags: `--config <path>`, `-u, --user <name>` (must match host `user` or `allowed_users`), `--json`, `--timeout <duration>`, `--version`.
Exit codes: `0` success (including `grep` with 0 matches), `1` SSH/runtime error, `2` config/policy/flag error.

| CLI Command | MCP Tool | Purpose |
| --- | --- | --- |
| `rlog init [--force]` | — | Create a starter `config.yaml` in your OS config dir (CLI-only) |
| `rlog add [--auth ssh\|vault]` | — | Interactively onboard a server and update `config.yaml` (CLI-only) |
| `rlog remove <host>` | — | Remove a host and delete its OS vault credential if present (CLI-only) |
| `rlog config` | — | Print the resolved `config.yaml` path (CLI-only) |
| `rlog hosts` | `list_hosts` | List configured host aliases, users, allowed paths, and units |
| `rlog ls <host> [dir]` | `list_logs` | List files in an allowlisted remote log directory |
| `rlog tail <host> <path>` | `tail_log` | Read the last N lines of a log file |
| `rlog head <host> <path>` | `head_log` | Read the first N lines of a log file |
| `rlog read <host> <path> [--start N] [--end M]` | `read_log` | Read a bounded 1-indexed line range (`sed -n 's,ep;eq'`) |
| `rlog grep <host> <path> <pattern>` | `grep_log` | Search a log file (uses `zgrep` for `.gz`) |
| `rlog journal <host> <unit>` | `read_journal` | Read `journalctl` output for an allowlisted systemd unit |
| `rlog status <host>` | `server_status` | Read `uptime`, `df -h -l`, and `free -h` |
| `rlog service <host> <unit>` | `service_status` | Read `systemctl status --no-pager --lines=0` for an allowlisted unit |
| `rlog mcp` | — | Start the MCP server over `stdio` |

## Security Guardrails

- **No arbitrary shell execution**: Fixed read-only commands with POSIX single-quoting and `--` option terminator.
- **Host, path, and unit allowlists**: Only configured host aliases, absolute paths inside `allowed_paths` (root `/` and `..` rejected), and units listed in `allowed_units`.
- **Symlink escape protection**: Remote `realpath -e --` check before reading/listing/grepping; target path is not leaked in MCP errors.
- **Resource limits**: Hard caps on `max_bytes`, `max_lines`, matches, context, and connect/command/handshake timeouts. Truncation aborts immediately to prevent hangs.
- **Value-only secret redaction**: Masks secret values while keeping keys/prefixes visible when a pattern uses `(?P<prefix>...)` (patterns without it redact the full match). Leaves URL paths and `#fragments` intact.
- **SSH keys by default + optional OS vault**: Uses SSH keys and `ssh-agent` by default (`rlog add` automates setup), or local `ssh` with `BatchMode=yes` and forwarding disabled. For servers that block SSH keys, `rlog add --auth vault` stores the password in the OS credential store (Windows Credential Manager / macOS Keychain / Linux Secret Service) — never in `config.yaml`. Strict `known_hosts` verification.
- **Opt-in audit log**: Set `defaults.audit_log` in `config.yaml` to append one JSON line per call silently to a file.
- **Server-side defense in depth**: Recommended dedicated read-only `logreader` user and `sshd_config` hardening in [SSH_SETUP.md](SSH_SETUP.md).

## Development & Testing

```bash
go test -race ./...
go vet ./...
golangci-lint run ./...
govulncheck ./...
```
