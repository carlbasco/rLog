# rLog manual

Reference documentation for `rlog`. For installation and quick start, see [the rLog README](../README.md).

## Commands and MCP tools

| CLI command | MCP tool | Purpose |
| --- | --- | --- |
| `rlog add [--auth vault\|ssh \| --key <file>]` | None | Add or update a server with `--name`, `--host`, `--port`, `-u`, `--path`, `--service`, or `--fingerprint` (CLI only) |
| `rlog remove <host> [--force]` | None | Remove the rLog-managed vault key, the OS vault entry, and the config entry in order (CLI only) |
| `rlog config` | None | Print the resolved `config.yaml` path (CLI only) |
| `rlog hosts` | `list_hosts` | List configured host aliases, users, allowed paths, and allowed services |
| `rlog ls <host> [dir]` | `list_logs` | List files in an allowlisted remote log directory newest-first with type, size, and date |
| `rlog tail <host> <path>` | `tail_log` | Read the last N lines of a log file (`.gz` is supported) |
| `rlog head <host> <path>` | `head_log` | Read the first N lines of a log file (`.gz` is supported) |
| `rlog read <host> <path> [--start N] [--end M]` | `read_log` | Read a bounded 1-indexed line range (`.gz` is supported) |
| `rlog grep <host> <path> <pattern> [--glob G] [--latest]` | `grep_log` | Search a log file or directory newest-first and non-recursive with extended regex (`.gz` uses `zgrep`) |
| `rlog journal <host> <service>` | `read_journal` | Read `journalctl` output for an allowlisted systemd service |
| `rlog status <host>` | `server_status` | Read `uptime`, `df -h -l`, and `free -h` |
| `rlog service <host> <service>` | `service_status` | Read `systemctl status --no-pager --lines=0` for an allowlisted service |
| `rlog mcp` | None | Start the MCP server over `stdio` |

### All CLI commands

```bash
# Setup and config (CLI only)
rlog add
rlog add --auth ssh
rlog add --key ~/.ssh/id_ed25519
rlog remove my-server
rlog config

# Inspect hosts, logs, and services
rlog hosts
rlog ls my-server /var/log/web
rlog tail my-server /var/log/web/error.log -n 50
rlog head my-server /var/log/web/error.log -n 50
rlog read my-server /var/log/web/error.log --start 100 --end 150
rlog grep my-server /var/log/web "502|503" --glob "*.log" --latest
rlog journal my-server nginx.service --since "1 hour ago"
rlog status my-server
rlog service my-server nginx.service

# MCP server
rlog mcp
```

### Global CLI flags, output notes, and exit codes

These global CLI flags apply to every command:

- `--config <path>` overrides `RLOG_CONFIG` and the default config path.
- `-u, --user <name>` selects a login user listed in `user` or `allowed_users`.
- `--json` writes structured JSON (including `notes`) to `stdout`.
- `--timeout <duration>` overrides `cmd_timeout` up to the configured maximum.
- `--version` prints the build version.

In CLI mode without `--json`, `rlog` prints notes (truncation, skipped files, reduced limits, and stderr warnings) to `stderr`. When printing to a terminal, `rlog` strips terminal control codes.

CLI commands return these exit codes:

- `0` means success, including `grep` with zero matches.
- `1` means an SSH or runtime error.
- `2` means a config, policy, or flag error.

## Configure hosts

`rlog` resolves `config.yaml` in this order:

1. The `--config <path>` flag.
2. The `RLOG_CONFIG` environment variable.
3. The OS user config directory (`~/.config/rlog/config.yaml` on Linux, `~/Library/Application Support/rlog/config.yaml` on macOS, or `%APPDATA%\rlog\config.yaml` on Windows).

Run `rlog config` to print the active path. `rlog` rejects unknown keys in `config.yaml`. Top-level `x-*` keys for YAML anchors and `<<` merges are allowed.

### Default config.yaml

This example shows a default `config.yaml` with commented optional settings and one host added with `rlog add`:

```yaml
defaults:
  connect_timeout: 10s
  cmd_timeout: 45s
  max_lines: 200
  max_bytes: 65536
  redact_secrets: true
  # audit_log: ~/.config/rlog/audit.log # optional JSONL audit log (grows indefinitely)
  # allowed_paths: # optional global fallback (fail closed if unset everywhere)
  #   - /var/{host}/logs

# extra_redact_patterns:
#   - '(?i)(?P<prefix>\bsession_id=)\S+'

hosts:
  my-server:
    hostname: server.example.com
    port: 22
    user: logreader
    use_keyring: true
    known_hosts: ~/.ssh/known_hosts
    allowed_paths:
      - /var/log/web
    # allowed_services:
    #   - nginx.service
```

Do not store passwords, private keys, or passphrases in `config.yaml`.

### Settings reference

| Setting | Scope | Default | Purpose |
| --- | --- | --- | --- |
| `connect_timeout` | `defaults` | `10s` | TCP connect and SSH handshake timeout |
| `cmd_timeout` | `defaults` | `45s` | Per-command timeout (kept below the 60s MCP client default) |
| `max_lines` | `defaults` | `200` | Maximum lines returned by `tail`, `head`, `read`, and `journal` |
| `max_bytes` | `defaults` | `65536` | Maximum output bytes per call (64 KB) |
| `redact_secrets` | `defaults` | `true` | Turn secret redaction on or off |
| `audit_log` | `defaults` | `""` (off) | Path to the JSONL audit log file (grows indefinitely, and `rlog` never rotates or clears it) |
| `allowed_paths` | `defaults`, `profiles`, or `hosts` | None (fail closed) | Absolute directory prefixes allowed for reading (no `*` or `..`) |
| `redact_patterns` | top-level | Built-in list | Replace the built-in redaction patterns entirely |
| `extra_redact_patterns` | top-level | None | Append custom redaction patterns alongside the active list |
| `profile` | `hosts` | None | Inherit fields from a named entry under `profiles` |
| `hostname` | `profiles` or `hosts` | None | Remote IP address or domain name |
| `port` | `profiles` or `hosts` | `22` | Remote SSH port |
| `user` | `profiles` or `hosts` | None | Default SSH username |
| `allowed_users` | `profiles` or `hosts` | None | Additional usernames allowed via `-u` or `user` |
| `key_path` | `profiles` or `hosts` | None | Path to an OpenSSH private key file |
| `use_agent` | `profiles` or `hosts` | `false` | Try keys from `ssh-agent` |
| `use_keyring` | `profiles` or `hosts` | `false` | Load the password from the OS credential vault |
| `use_vault_key` | `profiles` or `hosts` | `false` | Load the rLog-generated Ed25519 key from the OS credential vault |
| `known_hosts` | `profiles` or `hosts` | `~/.ssh/known_hosts` | Path to the OpenSSH `known_hosts` file |
| `use_system_ssh` | `hosts` | `false` | Delegate SSH transport to the local `ssh` binary |
| `ssh_alias` | `hosts` | None | Host alias in `~/.ssh/config` when `use_system_ssh` is `true` |
| `allowed_services` | `profiles` or `hosts` | None | Allowlisted systemd service names for `journal` and `service` |

To keep the built-in masking rules and add your own, use `extra_redact_patterns` instead of `redact_patterns`.

### Password in OS vault (default)

Add this host with `rlog add`. It stores the password in the OS credential vault and changes nothing on the server:

```yaml
hosts:
  app-server:
    hostname: 10.0.2.15
    port: 22
    user: logreader
    use_keyring: true
    known_hosts: ~/.ssh/known_hosts
    allowed_paths:
      - /var/log/myapp
```

### SSH key stored in OS vault

Add this host with `rlog add --auth ssh`. It generates a per-host Ed25519 key in the OS vault with no private key file on disk:

```yaml
hosts:
  vault-key-box:
    hostname: 10.0.2.16
    port: 22
    user: logreader
    use_vault_key: true
    known_hosts: ~/.ssh/known_hosts
    allowed_paths:
      - /var/log/nginx
```

### Existing OpenSSH key file

Add this host with `rlog add --key ~/.ssh/id_ed25519`. This option also works on headless Linux or WSL without an OS vault:

```yaml
hosts:
  key-box:
    hostname: 10.0.2.17
    port: 22
    user: logreader
    key_path: ~/.ssh/id_ed25519
    use_agent: true
    known_hosts: ~/.ssh/known_hosts
    allowed_paths:
      - /var/log/nginx
```

### Multiple users on one server

This example maps two users on one server to separate log directories:

```yaml
profiles:
  shared-box:
    hostname: 10.0.1.20
    key_path: ~/.ssh/id_ed25519
    use_agent: true
    allowed_paths:
      - /var/{user}/logs
    allowed_services:
      - nginx.service

hosts:
  box-web: { profile: shared-box, user: web }
  box-billing: { profile: shared-box, user: billing }
```

### Jump hosts and ProxyJump

Set `use_system_ssh: true` with an `ssh_alias` from `~/.ssh/config`:

```yaml
hosts:
  private-app:
    use_system_ssh: true
    ssh_alias: private-app-via-bastion
    allowed_paths:
      - /var/log/app
```

### Built-in redaction patterns

Setting `redact_patterns` replaces the built-in list entirely. To keep these patterns and add your own, use `extra_redact_patterns` instead.

```yaml
# redact_patterns:
#   - '(?i)(?P<prefix>bearer\s+)[a-z0-9\-._~+/]+=*'
#   - '(?i)(?P<prefix>(?:api[_-]?key|token|secret(?:[_-]?access)?(?:[_-]?key)?|password|passwd|pwd)\\"\s*:\s*\\")(?:[^"\\\r\n]|\\\\\\"|\\[^"\r\n])*'
#   - '(?i)(?P<prefix>[?&][a-z0-9_.-]*(?:api[_-]?key|token|secret(?:[_-]?access)?(?:[_-]?key)?|password|passwd|pwd)=)[^\s"''&#]+'
#   - '(?im)(?P<prefix>(?:^|[\s(\[{,;]|(?:^|:)[0-9]+[:-])["'']?[a-z0-9_.-]*?(?:api[_-]?key|token|secret(?:[_-]?access)?(?:[_-]?key)?|password|passwd|pwd)(?:["'']\s*:[ \t]*|[ \t]*=[ \t]*|[ \t]*:[ \t]+))(?:"(?:\\.|[^"\\\r\n])*"?|''(?:\\.|[^''\\\r\n])*''?|[^\s"'']+)'
#   - '(?im)(?P<prefix>(?:^|[\s(\[{,;]|(?:^|:)[0-9]+[:-])(?:password|passwd|pwd):)(?:"(?:\\.|[^"\\\r\n])*"?|''(?:\\.|[^''\\\r\n])*''?|[^\s"'']+)'
#   - '(?i)(?P<prefix>\bauthorization["'']?\s*[:=]\s*["'']?basic\s+)[a-z0-9+/=]+'
#   - '(?i)(?P<prefix>\b[a-z][a-z0-9+.-]*://[^\s:/@]*:)[^\s/@]+@'
#   - '(?i)(?P<prefix><(?:api[_-]?key|token|secret|password|passwd|pwd)>)[^<\r\n]*'
#   - '(?i)(?P<prefix>--(?:api[_-]?key|token|secret|password|passwd|pwd)[ =])(?:"[^"\r\n]*"?|''[^''\r\n]*''?|\S+)'
#   - 'AKIA[0-9A-Z]{16}'
#   - '-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)'
#   - '(?m)(?:^[A-Za-z0-9+/=]+\r?\n)+-----END [A-Z ]*PRIVATE KEY-----'
```

## Requirements and limits

- **Target servers.** Linux with GNU coreutils (`find`, `realpath`, `tail`, `head`, `sed`, `grep`, `zgrep`, and `gzip`) and a standard POSIX shell such as `bash`. `rlog` does not support BusyBox, AIX, macOS, or `fish`. To read `journalctl` output, you may need to add the user to the `systemd-journal` or `adm` group.
- **Authentication.** `rlog` supports passwords, SSH keys, and `ssh-agent`. It does not support second-factor authentication (2FA or MFA).

### Fixed maximum limits

| Setting | Default | Maximum |
| --- | --- | --- |
| `grep` matches (`-m` or `max_matches`) | 50 | 500 |
| `grep` files per directory (`--max-files`) | 10 | 50 |
| `grep` context lines (`-C` or `context`) | 0 | 5 |
| `ls` entries (`--limit` or `limit`) | 100 | 1,000 |

Directory `grep` searches only the top level of the directory (non-recursive).

## Manage credentials, move PCs, and uninstall

- **Change a password.** Run `rlog add --name my-server` and enter the new password. In MCP mode, `rlog` reads the vault on each connection and tracks rejected passwords by username and password hash. The updated password works without restarting your AI app.
- **Update paths or services only.** Run `rlog add --name my-server --path /new/logs`. Both `--path` and `--service` replace the full list. `rlog` keeps your existing login method and profile settings. Pass `--service ""` to clear service access. An explicit `allowed_services: []` overrides services inherited from a profile.
- **Use several config files.** Vault entries are keyed by host alias and username. Two config files with the same alias and username share one vault entry. If you remove a host from one file, you also delete the saved login for the other file.
- **Move to a new PC.** Copy `config.yaml` and any SSH key files referenced by `key_path` to the new machine. Then run `rlog add --name <host>` for each host to save credentials in the new OS vault.
- **Uninstall completely.** Run `rlog remove <host>` for each host to remove any vault-managed SSH key from the server and delete OS vault entries. Check `rlog config`, then delete `config.yaml` and any `audit.log`. Remove the `rlog` entry from your MCP client config and delete the `rlog` binary. For `key_path` hosts, `rlog remove` never deletes your key file or its `authorized_keys` line on the server. Remove that line manually if you want to revoke it.

## Security guardrails

`rlog` enforces these guardrails on both CLI and MCP requests:

- **Fixed read-only commands.** `rlog` never runs arbitrary shell strings. It POSIX single-quotes every argument after a `--` option terminator.
- **Strict allowlists.** Requests accept only configured host aliases, absolute paths inside `allowed_paths`, and services listed in `allowed_services`. `rlog` rejects root `/` and `..` segments.
- **Symlink escape protection.** `rlog` resolves remote paths with `realpath -e --` before reading, listing, or searching. MCP errors do not expose resolved target paths.
- **Hard resource limits.** Configured caps bound `max_bytes`, `max_lines`, matches, context, and connect, handshake, and command timeouts. For large output, `rlog` keeps the relevant end. That means the newest lines for `tail`, `journal`, and `grep --latest`, and the start for `head`, `read`, and non-latest `grep`.
- **Value-only secret redaction.** Patterns that define `(?P<prefix>...)` keep the key visible and mask only the value. Patterns without that group redact the whole match. `rlog` redacts unquoted passwords that contain `#` or `&` completely. In URL query parameters, it stops at `&` and `#` boundaries.
- **One-shot password auth and MCP lockout protection.** `rlog` sends a saved password at most once per connection. In MCP mode, it serializes attempts for the same username and password hash. A rejected password is blocked immediately across all host entries until the saved password changes in the OS vault. You do not need to restart your AI app. Incomplete logins (a timeout or drop after sending) allow one retry before blocking. Each AI app runs its own `rlog` process. CLI commands cannot remember past failures between runs. If a CLI login fails, do not retry. Run `rlog add`.
- **OS vault and strict host verification.** `rlog` verifies host keys against `known_hosts` and restricts negotiated algorithms to saved host key types. It prompts only for truly unknown hosts. It never prompts for revoked keys or changed host keys.
- **AI apps with shell access.** An AI app that can run arbitrary shell commands can bypass `rlog` limits by using the saved login or editing `config.yaml`. Use a read-only server account. Block `ssh` and the `rlog` config file in your AI app.
- **Sanitized MCP errors.** MCP tool errors omit local key paths, `known_hosts` paths, and internal IP addresses.
- **Opt-in audit logging.** Set `defaults.audit_log` in `config.yaml` to append one JSON line per call, including the user and the redacted search pattern. The file grows indefinitely, and `rlog` never rotates or clears it.

## Develop and test

Run the local check suite before you open a pull request:

```bash
go test -race ./...
go vet ./...
golangci-lint run ./...
govulncheck ./...
```
