# rLog

`rlog` is a cross-platform CLI and MCP tool written in Go for read-only remote log and health inspection over SSH. It runs on Linux, macOS, and Windows.

It exposes two modes that share one core engine and one set of guardrails:

- **CLI mode** (`rlog <command>`) runs in your terminal and in coding agents with shell access.
- **MCP server mode** (`rlog mcp`) runs over `stdio` for Model Context Protocol (MCP) clients.

## Requirements and limits

- **Target servers:** Linux with GNU coreutils (`find`, `realpath`, `tail`, `head`, `sed`, `grep`, `zgrep`, `gzip`) and a standard POSIX shell such as `bash`. BusyBox, AIX, macOS, and `fish` are not supported. Reading `journalctl` output may require adding the user to the `systemd-journal` or `adm` group.
- **Authentication:** Password, SSH key, and `ssh-agent` are supported. Second-factor authentication (2FA/MFA) is not supported.
- **Jump hosts / ProxyJump:** Set `use_system_ssh: true` with an `ssh_alias` from `~/.ssh/config`:
  ```yaml
  hosts:
    private-app:
      use_system_ssh: true
      ssh_alias: private-app-via-bastion
      allowed_paths:
        - /var/log/app
  ```

### Fixed maximum limits

| Setting | Default | Maximum |
| --- | --- | --- |
| `grep` matches (`-m` / `max_matches`) | 50 | 500 |
| `grep` files per directory (`--max-files`) | 10 | 50 |
| `grep` context lines (`-C` / `context`) | 0 | 5 |
| `ls` entries (`--limit` / `limit`) | 100 | 1,000 |

Directory `grep` searches the top level only (non-recursive).

## Install

Default `rlog` and `rlog add` use pure Go. You need the OpenSSH client (`ssh`) only when you set `use_system_ssh: true` on a host.

### Download a prebuilt binary

Download the binary for your OS from the [rLog Releases page](https://github.com/carlbasco/rLog/releases). Pre-releases (beta tags such as `v0.1.0-beta.1`) are listed on the Releases page; `/releases/latest` points only to stable releases.

- **Windows:** Download `rlog-windows-amd64.exe` or `rlog-windows-arm64.exe` and `checksums.txt`. The unsigned executable may trigger a SmartScreen warning. Verify the hash in PowerShell before running it:
  ```powershell
  Get-FileHash .\rlog-windows-amd64.exe -Algorithm SHA256
  Select-String "rlog-windows-amd64.exe" .\checksums.txt
  ```
  Rename the file to `rlog.exe` and move it to a folder such as `C:\tools`. Add that folder under **Environment Variables > User variables > Path**. Close your AI app before replacing an existing `rlog.exe`.
  Use **PowerShell 7** (or Windows Terminal) rather than PowerShell 5.1, which strips double quotes from search text. Avoid Git Bash for remote paths (or prefix commands with `MSYS_NO_PATHCONV=1`).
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

1. Add a server. `rlog add` runs only in the CLI and is never exposed to MCP.

   **Default — password in the OS credential vault** (changes nothing on the server):

   ```bash
   rlog add
   ```

   `rlog add` verifies your login, checks each allowed log path with `realpath -e`, saves the password in Windows Credential Manager, macOS Keychain, or Linux Secret Service, and writes `use_keyring: true` to `config.yaml`.

   **Optional — restricted per-host SSH key stored in the OS vault** (survives password rotation):

   ```bash
   rlog add --auth ssh
   ```

   `rlog add --auth ssh` generates a separate Ed25519 key for that host, stores the private key in the OS vault (no key file on disk), asks before adding a restricted public key (`no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding`) to `~/.ssh/authorized_keys`, verifies key-only login, and writes `use_vault_key: true`.

   **Optional — existing OpenSSH key file** (also works on headless Linux/WSL without an OS vault):

   ```bash
   rlog add --key ~/.ssh/id_ed25519
   ```

   `rlog add --key` saves the absolute key file path in `config.yaml`. If the key has a passphrase, it asks once and stores the passphrase in the OS vault (or falls back to `ssh-agent` when no OS vault is available). PuTTY/WinSCP `.ppk` keys must be exported in OpenSSH format with PuTTYgen first.

   You can pass answers as flags (passwords and passphrases are always prompted interactively, never accepted as flags or environment variables):

   ```bash
   rlog add --name my-server --host server.example.com --user logreader --path /var/log/web --path /srv/apps/orders/logs
   ```

   If the OS vault is unavailable, `rlog add` stops up front and points you to `--key <file>`.

2. Run a read-only command against the new host:

   ```bash
   rlog hosts
   rlog ls my-server /var/log/web
   rlog tail my-server /var/log/web/error.log -n 50
   rlog grep my-server /var/log/web/error.log "502|503" --json
   rlog status my-server
   ```

   `rlog grep` uses extended regex (`\d` is not supported, use `[0-9]`). For text with symbols such as `foo(bar)`, pass `-F` / `--fixed-strings`.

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

## Manage credentials, move PCs, and uninstall

- **Change a password:** Run `rlog add --name my-server` and enter the new password. In MCP mode, `rlog` reads the vault on each connection and tracks rejected passwords by username and password hash, so the updated password works without restarting your AI app.
- **Update paths or units only:** Run `rlog add --name my-server --path /new/logs` (note: `--path` and `--unit` replace the full list). Your existing login method and profile settings are preserved. Use `--unit ""` to clear service access; an explicit `allowed_units: []` overrides units inherited from a profile.
- **Several config files:** Vault entries are keyed by host alias and username. Two config files that share the same alias and username share the same vault entry, so removing a host from one also deletes the other's saved login.
- **Move to a new PC:** Copy `config.yaml` (and any SSH key files referenced by `key_path`) to the new machine, then run `rlog add --name <host>` for each host to save credentials in the new OS vault.
- **Uninstall completely:** Run `rlog remove <host>` for each host (which removes any vault-managed SSH key from the server and deletes OS vault entries), delete `config.yaml` (check `rlog config`) and any `audit.log`, remove the `rlog` entry from your MCP client config, and delete the `rlog` binary. For `key_path` hosts, `rlog remove` never deletes your key file or its `authorized_keys` line on the server — remove that line manually if you want to revoke it.

## Configure hosts

`rlog` resolves `config.yaml` in this order:

1. The `--config <path>` flag.
2. The `RLOG_CONFIG` environment variable.
3. The OS user config directory (`~/.config/rlog/config.yaml` on Linux, `~/Library/Application Support/rlog/config.yaml` on macOS, or `%APPDATA%\rlog\config.yaml` on Windows).

Run `rlog config` to print the active path. Unknown keys in `config.yaml` are rejected (top-level `x-*` keys for YAML anchors and `<<` merges are allowed).

### Settings reference

| Setting | Scope | Default | Purpose |
| --- | --- | --- | --- |
| `connect_timeout` | `defaults` | `10s` | TCP connect and SSH handshake timeout |
| `cmd_timeout` | `defaults` | `45s` | Per-command timeout (kept below the 60s MCP client default) |
| `max_lines` | `defaults` | `200` | Maximum lines returned by `tail`, `head`, `read`, and `journal` |
| `max_bytes` | `defaults` | `65536` | Maximum output bytes per call (64 KB) |
| `redact_secrets` | `defaults` | `true` | Enable or disable all secret redaction |
| `audit_log` | `defaults` | `""` (off) | Path to JSONL audit log file (grows indefinitely; rLog never rotates or clears it) |
| `allowed_paths` | `defaults` / `profiles` / `hosts` | none (fail closed) | Absolute directory prefixes allowed for reading (no `*` or `..`) |
| `redact_patterns` | top-level | built-in list | Replaces the built-in redaction patterns entirely |
| `extra_redact_patterns` | top-level | none | Appends custom redaction patterns alongside the active list |
| `profile` | `hosts` | none | Inherit fields from a named entry under `profiles` |
| `hostname` | `profiles` / `hosts` | none | Remote IP or domain name |
| `port` | `profiles` / `hosts` | `22` | Remote SSH port |
| `user` | `profiles` / `hosts` | none | Default SSH username |
| `allowed_users` | `profiles` / `hosts` | none | Additional usernames allowed via `-u` / `user` |
| `key_path` | `profiles` / `hosts` | none | Path to an OpenSSH private key file |
| `use_agent` | `profiles` / `hosts` | `false` | Try keys from `ssh-agent` |
| `use_keyring` | `profiles` / `hosts` | `false` | Load password from the OS credential vault |
| `use_vault_key` | `profiles` / `hosts` | `false` | Load rLog-generated Ed25519 key from the OS credential vault |
| `known_hosts` | `profiles` / `hosts` | `~/.ssh/known_hosts` | Path to OpenSSH `known_hosts` file |
| `use_system_ssh` | `hosts` | `false` | Delegate SSH transport to the local `ssh` binary |
| `ssh_alias` | `hosts` | none | Host alias in `~/.ssh/config` when `use_system_ssh: true` |
| `allowed_units` | `profiles` / `hosts` | none | Allowlisted systemd unit names for `journal` and `service` |

To keep the built-in masking rules while adding your own, use `extra_redact_patterns` instead of `redact_patterns`.

This example maps two users on one server to separate log directories:

```yaml
profiles:
  shared-box:
    hostname: 10.0.1.20
    key_path: ~/.ssh/id_ed25519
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
- `--json` writes structured JSON (including `notes`) to `stdout`.
- `--timeout <duration>` overrides `cmd_timeout` (capped at the configured maximum).
- `--version` prints the build version.

In CLI mode without `--json`, notes (truncation, skipped files, reduced limits, stderr warnings) are printed on `stderr`. Terminal control codes are stripped when printing to a terminal.

CLI exit codes follow these values:

- `0` indicates success, including `grep` with zero matches.
- `1` indicates an SSH or runtime error.
- `2` indicates a config, policy, or flag error.

| CLI command | MCP tool | Purpose |
| --- | --- | --- |
| `rlog add [--auth vault\|ssh \| --key <file>]` | — | Add or update a server (supports `--name`, `--host`, `--port`, `-u`, `--path`, `--unit`, `--fingerprint`; CLI only) |
| `rlog remove <host> [--force]` | — | Remove rLog-managed vault key, OS vault entry, and config entry in order (CLI only) |
| `rlog config` | — | Print the resolved `config.yaml` path (CLI only) |
| `rlog hosts` | `list_hosts` | List configured host aliases, users, allowed paths, and units |
| `rlog ls <host> [dir]` | `list_logs` | List files in an allowlisted remote log directory newest-first with type, size, and date |
| `rlog tail <host> <path>` | `tail_log` | Read the last N lines of a log file (`.gz` supported) |
| `rlog head <host> <path>` | `head_log` | Read the first N lines of a log file (`.gz` supported) |
| `rlog read <host> <path> [--start N] [--end M]` | `read_log` | Read a bounded 1-indexed line range (`.gz` supported) |
| `rlog grep <host> <path> <pattern> [--glob G] [--latest]` | `grep_log` | Search a log file or directory newest-first, non-recursive (extended regex; `.gz` uses `zgrep`) |
| `rlog journal <host> <unit>` | `read_journal` | Read `journalctl` output for an allowlisted systemd unit |
| `rlog status <host>` | `server_status` | Read `uptime`, `df -h -l`, and `free -h` |
| `rlog service <host> <unit>` | `service_status` | Read `systemctl status --no-pager --lines=0` for an allowlisted unit |
| `rlog mcp` | — | Start the MCP server over `stdio` |

## Security guardrails

`rlog` enforces these guardrails on both CLI and MCP requests:

- **Fixed read-only commands.** `rlog` never executes arbitrary shell strings. Every argument is POSIX single-quoted after a `--` option terminator.
- **Strict allowlists.** Requests accept only configured host aliases, absolute paths inside `allowed_paths`, and units listed in `allowed_units`. Root `/` and `..` segments are rejected.
- **Symlink escape protection.** `rlog` resolves remote paths with `realpath -e --` before reading, listing, or searching. MCP errors do not expose resolved target paths.
- **Hard resource limits.** Configurable caps bound `max_bytes`, `max_lines`, matches, context, and connect, handshake, and command timeouts. Commands that return large output keep the relevant end (newest lines for `tail`, `journal`, and `grep --latest`; start for `head`, `read`, and non-latest `grep`).
- **Value-only secret redaction.** Patterns that define `(?P<prefix>...)` keep the key visible and mask only the value. Patterns without that group redact the whole match. Unquoted passwords containing `#` or `&` are redacted completely, while URL query parameters preserve `&` and `#` boundaries.
- **One-shot password auth and MCP lockout protection.** Saved passwords are sent at most once per connection. In MCP mode, attempts for the same username and password hash are serialized; a rejected password is blocked immediately across all host entries until the saved password changes in the OS vault (no AI app restart required), and incomplete logins (timeout or drop after sending) allow one retry before blocking. Each AI app runs its own `rlog` process. CLI commands cannot remember past failures between runs — if login fails, do not retry; run `rlog add`.
- **OS vault and strict host verification.** `rlog` verifies host keys against `known_hosts`, restricts negotiated algorithms to saved host key types, and prompts only for truly unknown hosts (never for revoked keys or changed host keys).
- **AI apps with shell access.** An AI app that can run arbitrary shell commands can bypass rLog's limits by using the saved login or editing `config.yaml`. Use a read-only server account and block `ssh` and rLog's config file in the AI app.
- **Sanitized MCP errors.** MCP tool errors omit local key paths, `known_hosts` paths, and internal IP addresses.
- **Opt-in audit logging.** Set `defaults.audit_log` in `config.yaml` to append one JSON line per call (including user and redacted search pattern). The file grows indefinitely and rLog never rotates or clears it.

## Develop and test

Run the full local check suite before opening a pull request:

```bash
go test -race ./...
go vet ./...
golangci-lint run ./...
govulncheck ./...
```
