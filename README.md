# rLog (`rlog`)

A single, cross-platform Go binary (Linux, macOS, Windows) for **read-only remote log and health inspection over SSH**.

It provides two modes backed by the same core engine and guardrails:
- **CLI mode** (`rlog <subcommand>`) for terminal use and coding agents with shell access.
- **MCP server mode** (`rlog mcp`) over `stdio` for MCP-compatible AI apps.

## Installation

**Prerequisites:**
- [Go 1.26+](https://go.dev/dl/) (use the latest `1.26.x` patch release to pick up stdlib security fixes)
- OpenSSH client (`ssh` and `ssh-keygen`, built into modern Linux, macOS, and Windows)

### Option 1: `go install` (recommended)
```bash
git clone https://github.com/carlbasco/rLog.git
cd rLog
go install ./cmd/rlog
```
This installs `rlog` (`rlog.exe` on Windows) into Go's bin directory:
- Linux / macOS: `~/go/bin` — if not already on `PATH`, add `export PATH="$HOME/go/bin:$PATH"` to `~/.bashrc` or `~/.zshrc`
- Windows: `%USERPROFILE%\go\bin` — if not already on `PATH`, add it under **Environment Variables -> User variables -> Path**

### Option 2: Build manually and add to `PATH`

#### Linux / macOS
```bash
git clone https://github.com/carlbasco/rLog.git
cd rLog
go build -o rlog ./cmd/rlog
sudo mv rlog /usr/local/bin/rlog   # already on PATH
# Or move to ~/.local/bin/rlog and add: export PATH="$HOME/.local/bin:$PATH"
```

#### Windows (PowerShell)
```powershell
git clone https://github.com/carlbasco/rLog.git
cd rLog
go build -o rlog.exe ./cmd/rlog
New-Item -ItemType Directory -Force C:\tools | Out-Null
Move-Item rlog.exe C:\tools\rlog.exe
```
Add `C:\tools` to your `PATH` (**Edit the system environment variables -> Environment Variables -> User variables -> Path -> Edit -> New -> `C:\tools`**), then open a new terminal.

### Cross-compile for Windows from Linux / macOS
```bash
GOOS=windows GOARCH=amd64 go build -o rlog.exe ./cmd/rlog
```

Verify from any directory:
```bash
rlog --help
```

## Quick Start

1. **Set up SSH keys** (no passwords stored in config): follow [SSH_SETUP.md](SSH_SETUP.md).
2. **Create your config file** outside any git repo or agent workspace:
   - Linux / macOS: `~/.config/rlog/config.yaml`
   - Windows: `%APPDATA%\rlog\config.yaml`
   - Override with `--config <path>` or `RLOG_CONFIG`

   Copy [config.example.yaml](config.example.yaml) and update your hosts, `allowed_paths`, and `allowed_units`.
3. **Run CLI commands:**
   ```bash
   rlog hosts
   rlog ls prod-api /var/log/nginx
   rlog tail prod-api /var/log/nginx/error.log -n 50
   rlog grep prod-api /var/log/nginx/error.log "502" --json
   rlog journal prod-api nginx.service -n 100
   rlog status prod-api
   rlog service prod-api nginx.service
   ```
4. **Register as an MCP server** (optional):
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

Global CLI flags: `--config <path>`, `--json`, `--timeout <duration>`.
Exit codes: `0` success (including `grep` with 0 matches), `1` SSH/runtime error, `2` config/policy/flag error.

| CLI Command | MCP Tool | Purpose |
| --- | --- | --- |
| `rlog hosts` | `list_hosts` | List configured host aliases, allowed paths, and allowed units |
| `rlog ls <host> [dir]` | `list_logs` | List files in an allowlisted remote log directory |
| `rlog tail <host> <path>` | `tail_log` | Read the last N lines of a log file |
| `rlog head <host> <path>` | `head_log` | Read the first N lines of a log file |
| `rlog read <host> <path> --start N [--end M]` | `read_log` | Read a bounded 1-indexed line range (`sed -n 's,ep;eq'`) |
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
- **SSH keys only**: Uses SSH keys and `ssh-agent` (or local `ssh` with `BatchMode=yes` and forwarding disabled). Strict `known_hosts` verification; no plaintext passwords in config.
- **Opt-in audit log**: Set `defaults.audit_log` in `config.yaml` to append one JSON line per call silently to a file.
- **Server-side defense in depth**: Recommended dedicated read-only `logreader` user and `sshd_config` hardening in [SSH_SETUP.md](SSH_SETUP.md).

## Development & Testing

```bash
go test -race ./...
go vet ./...
golangci-lint run ./...
govulncheck ./...
```
