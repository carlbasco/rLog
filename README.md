# rLog

`rlog` is a cross-platform CLI and MCP tool written in Go for read-only remote log and health inspection over SSH. It runs on Linux, macOS, and Windows.

`rlog` has two modes that share one engine and one set of guardrails:

- **CLI mode** (`rlog <command>`) runs in your terminal and in coding agents with shell access.
- **MCP server mode** (`rlog mcp`) runs over `stdio` for Model Context Protocol (MCP) clients.

## Install

Default `rlog` and `rlog add` use pure Go. You need the OpenSSH client (`ssh`) only when you set `use_system_ssh: true` on a host.

Download the binary for your operating system from the [rLog Releases page](https://github.com/carlbasco/rLog/releases). Beta tags such as `v0.1.0-beta.1` appear on the Releases page. The `/releases/latest` URL points only to stable releases.

<details>
<summary><strong>Windows</strong></summary>

1. Download `rlog-windows-amd64.exe` or `rlog-windows-arm64.exe`, along with `checksums.txt`. The unsigned executable may trigger a SmartScreen warning.
2. Verify the SHA256 hash in PowerShell before you run the binary:

```powershell
Get-FileHash .\rlog-windows-amd64.exe -Algorithm SHA256
Select-String "rlog-windows-amd64.exe" .\checksums.txt
```

3. If you are replacing an existing `rlog.exe`, close your AI app first.
4. Rename the file to `rlog.exe` and move it to a folder such as `C:\tools`.
5. Add that folder under **Environment Variables > User variables > Path**.

Use **PowerShell 7** or Windows Terminal. PowerShell 5.1 strips double quotes from search text. Avoid Git Bash for remote paths, or prefix commands with `MSYS_NO_PATHCONV=1`.

</details>

<details>
<summary><strong>Linux</strong></summary>

Make the binary executable and move it onto `PATH`:

```bash
chmod +x rlog-linux-amd64
sudo mv rlog-linux-amd64 /usr/local/bin/rlog
```

</details>

<details>
<summary><strong>macOS</strong></summary>

The release binary is unsigned, so remove the Gatekeeper quarantine attribute first. Then make it executable and move it onto `PATH`:

```bash
xattr -d com.apple.quarantine rlog-darwin-arm64
chmod +x rlog-darwin-arm64
sudo mv rlog-darwin-arm64 /usr/local/bin/rlog
```

On Intel Macs, replace `rlog-darwin-arm64` with `rlog-darwin-amd64`.

</details>

<details>
<summary><strong>Build from source (Go 1.26 or later)</strong></summary>

On Linux and macOS, clone the repository and install `rlog` into `~/go/bin`:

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

If `%USERPROFILE%\go\bin` is not on your `PATH`, add `%USERPROFILE%\go\bin` under **Environment Variables > User variables > Path**. Then open a new terminal.

</details>

Confirm that `rlog` runs from any directory:

```bash
rlog --version
```

You should see the installed version string.

## Quick start

1. Add a server. `rlog add` runs only in the CLI and is never exposed to MCP.

   The default option stores your password in the OS credential vault and changes nothing on the server:

   ```bash
   rlog add
   ```

   `rlog add` verifies your login and checks each allowed log path with `realpath -e`. It saves the password in Windows Credential Manager, macOS Keychain, or Linux Secret Service. Then it writes `use_keyring: true` to `config.yaml`.

   <details>
   <summary><strong>Other auth options (`--auth ssh`, `--key`, and flags)</strong></summary>

   **Restricted per-host SSH key in the OS vault.** Use this option when passwords rotate:

   ```bash
   rlog add --auth ssh
   ```

   `rlog add --auth ssh` generates a separate Ed25519 key for the host. It stores the private key in the OS vault with no key file on disk. It asks before it adds a restricted public key (`no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding`) to `~/.ssh/authorized_keys`. It then verifies key-only login and writes `use_vault_key: true`.

   **Existing OpenSSH key file.** Use this option on headless Linux or WSL without an OS vault:

   ```bash
   rlog add --key ~/.ssh/id_ed25519
   ```

   `rlog add --key` saves the absolute key file path in `config.yaml`. If the key has a passphrase, `rlog add` asks once and stores the passphrase in the OS vault. If no OS vault is available, it falls back to `ssh-agent`. Export PuTTY or WinSCP `.ppk` keys to OpenSSH format with PuTTYgen first.

   You can pass host settings as flags. `rlog add` always prompts interactively for passwords and passphrases. It never accepts secrets through flags or environment variables:

   ```bash
   rlog add --name my-server --host server.example.com --user logreader --path /var/log/web --path /srv/apps/orders/logs
   ```

   If the OS vault is unavailable, `rlog add` stops up front and tells you to use `--key <file>`.

   </details>

2. Run read-only commands against the new host:

   ```bash
   rlog hosts
   rlog ls my-server /var/log/web
   rlog tail my-server /var/log/web/error.log -n 50
   rlog grep my-server /var/log/web/error.log "502|503" --json
   rlog status my-server
   ```

   `rlog hosts` prints `my-server` with its allowed paths. `rlog grep` uses extended regex, where `\d` is not supported and you use `[0-9]` instead. For text with symbols such as `foo(bar)`, pass `-F` or `--fixed-strings`.

3. If you use an MCP app, add `rlog` to its MCP client config. Restart the MCP client after you add or remove a host.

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

   On Windows, if `rlog.exe` is not on `PATH`, replace `"rlog"` with the full path (for example `"C:\\tools\\rlog.exe"`).

## Documentation

Read [the rLog manual](docs/MANUAL.md) for full reference details:

- [Commands and MCP tools](docs/MANUAL.md#commands-and-mcp-tools)
- [Configure hosts](docs/MANUAL.md#configure-hosts)
- [Requirements and limits](docs/MANUAL.md#requirements-and-limits)
- [Manage credentials, move PCs, and uninstall](docs/MANUAL.md#manage-credentials-move-pcs-and-uninstall)
- [Security guardrails](docs/MANUAL.md#security-guardrails)
- [Develop and test](docs/MANUAL.md#develop-and-test)
