# SSH Key Setup Guide for rLog (`rlog`)

This guide shows how to move from an existing SSH `username` + `password` + `host` + `port` login to **SSH keys** so `rlog` can connect non-interactively without storing passwords in any config file.

## Prerequisites

You already have:
- Remote server `host` (IP or domain)
- SSH `port` (usually `22`)
- An existing `username` and `password` that can log in via SSH
- OpenSSH client installed (`ssh` and `ssh-keygen`, built into modern Windows, macOS, and Linux)

---

## Step 1: Generate an SSH Key Pair

Run this on your local machine (works identically on Windows PowerShell, Linux, and macOS):

```powershell
ssh-keygen -t ed25519
```

- Press **Enter** to accept the default path:
  - Linux / macOS: `~/.ssh/id_ed25519` (private) and `~/.ssh/id_ed25519.pub` (public)
  - Windows: `%USERPROFILE%\.ssh\id_ed25519` (private) and `%USERPROFILE%\.ssh\id_ed25519.pub` (public)
- Set a **passphrase** when prompted. This encrypts the private key on disk so it cannot be used even if someone copies the file.

> Never share or commit the private key (`id_ed25519`). Only the public key (`id_ed25519.pub`) goes on the server.

---

## Step 2: Copy the Public Key to the Remote Server

This uses your existing `username` and `password` **one last time**. Replace `<port>`, `<user>`, and `<host>` with your values.

### Linux / macOS
```bash
ssh-copy-id -p <port> <user>@<host>
```

### Windows PowerShell
```powershell
type "$env:USERPROFILE\.ssh\id_ed25519.pub" | ssh -p <port> <user>@<host> "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

---

## Step 3: Lock Down Permissions & Load Into `ssh-agent`

Loading your key into `ssh-agent` lets you unlock it once per session instead of typing the passphrase on every `rlog` command.

### Linux / macOS
```bash
chmod 600 ~/.ssh/id_ed25519
eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519
```

### Windows PowerShell
Restrict the private key so only your Windows user can read it (equivalent of `chmod 600`):
```powershell
icacls "$env:USERPROFILE\.ssh\id_ed25519" /inheritance:r /grant:r "$($env:USERNAME):(R)"
```

Enable and start the built-in Windows OpenSSH Agent service (run PowerShell as Administrator once for `Set-Service`):
```powershell
Set-Service -Name ssh-agent -StartupType Automatic
Start-Service ssh-agent
ssh-add "$env:USERPROFILE\.ssh\id_ed25519"
```

---

## Step 4: Test Non-Interactive Login & Add to SSH Config

Verify that SSH logs in using your key without asking for a password:

```bash
ssh -o BatchMode=yes -p <port> <user>@<host> echo ok
```

If this prints `ok` immediately without a password prompt, key authentication is working.

### Recommended: Define the Host in `~/.ssh/config`

File location:
- Linux / macOS: `~/.ssh/config`
- Windows: `%USERPROFILE%\.ssh\config`

```text
Host prod-api
    HostName 10.0.1.20
    Port 22
    User logreader
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
```

With this alias configured, `rlog`'s `config.yaml` only needs `use_system_ssh: true`, `ssh_alias: prod-api`, and `allowed_paths` — no IPs, usernames, or key paths required in `config.yaml`.

---

## Step 5: (Recommended) Create a Dedicated Read-Only User

Avoid using your admin/root account for `rlog`. On the remote Linux server, create a dedicated `logreader` user with read-only access to logs:

```bash
sudo adduser --disabled-password --gecos "" logreader
sudo usermod -aG adm,systemd-journal logreader

# Grant read-only access to custom app log directories (if needed)
sudo setfacl -R -m u:logreader:rX /srv/api/logs
sudo setfacl -R -d -m u:logreader:rX /srv/api/logs
```

Add your public key to `/home/logreader/.ssh/authorized_keys` with restrictions prefixed to the line:

```text
no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA... logreader@workstation
```

Optionally harden `/etc/ssh/sshd_config` for the `logreader` account (disabling TTY, forwarding, and SFTP, and restricting commands via a `ForceCommand` wrapper):

```text
Match User logreader
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    DisableForwarding yes
    PermitUserEnvironment no
    ForceCommand /usr/local/bin/rlog-shell
```

If you add `/usr/local/bin/rlog-shell`, allow only the read-only binaries `rlog` uses (`ls`, `tail`, `head`, `sed -n`, `grep`, `zgrep`, `journalctl`, `realpath`, `uptime`, `df`, `free`, `systemctl`) against approved paths/units. Consider wrapping `grep`/`zgrep` with `timeout <secs>` so zero-match scans on huge files cannot keep running after disconnect.

---

## Fallback: If a Server Strictly Requires Username/Password

`rlog` does **not** support storing plaintext passwords or passphrases in `config.yaml`.

If a legacy server forbids SSH key authentication:
1. Do not hardcode the password in `config.yaml`, scripts, or environment variables committed to git.
2. Retrieve the password at runtime from your OS credential store (**Windows Credential Manager**, **macOS Keychain**, or **Linux Secret Service**) or a secret manager.
3. Prefer enabling SSH keys for a dedicated read-only user whenever you control the server.
