package setup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"rlog/internal/policy"
)

const StarterConfigYAML = `# rLog configuration (no passwords or private keys stored here).
# Use "rlog add" to onboard servers automatically.

defaults:
  connect_timeout: 5s
  cmd_timeout: 15s
  max_lines: 200
  max_bytes: 65536
  redact_secrets: true
  # audit_log: ~/.config/rlog/audit.log

# profiles:
#   web:
#     user: logreader
#     key_path: ~/.ssh/rlog_ed25519
#     use_agent: true
#     allowed_paths:
#       - /var/log/nginx
#     allowed_units:
#       - nginx.service

hosts: {}
`

func InitConfig(cfgPath string, force bool) error {
	if !force {
		if _, err := os.Stat(cfgPath); err == nil {
			return fmt.Errorf("%s already exists (use --force to overwrite)", cfgPath)
		}
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	return os.WriteFile(cfgPath, []byte(StarterConfigYAML), 0o600)
}

// EnsureEd25519Key returns the single-line authorized_keys public key entry for keyPath,
// creating a new ed25519 key pair (0700 dir, 0600 private key, 0600 .pub) if missing.
func EnsureEd25519Key(keyPath string) (pubKeyLine string, created bool, err error) {
	pubPath := keyPath + ".pub"
	if _, statErr := os.Stat(keyPath); statErr == nil {
		if pubBytes, readErr := os.ReadFile(pubPath); readErr == nil { // #nosec G304 -- operator key path.
			line := strings.TrimSpace(string(pubBytes))
			if line != "" {
				return line, false, nil
			}
		}
		privBytes, readErr := os.ReadFile(keyPath) // #nosec G304 -- operator key path.
		if readErr != nil {
			return "", false, fmt.Errorf("read existing SSH key: %w", readErr)
		}
		signer, parseErr := ssh.ParsePrivateKey(privBytes)
		if parseErr != nil {
			return "", false, fmt.Errorf("parse existing SSH key: %w", parseErr)
		}
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		return line, false, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", false, statErr
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", false, fmt.Errorf("generate ed25519 key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", false, fmt.Errorf("encode SSH public key: %w", err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "rlog")
	if err != nil {
		return "", false, fmt.Errorf("encode SSH private key: %w", err)
	}

	hostLabel, _ := os.Hostname()
	if hostLabel == "" {
		hostLabel = "workstation"
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " rlog@" + hostLabel

	if err = os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return "", false, fmt.Errorf("create .ssh directory: %w", err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		return "", false, fmt.Errorf("write private key: %w", err)
	}
	if err = os.WriteFile(pubPath, []byte(pubLine+"\n"), 0o600); err != nil {
		return "", false, fmt.Errorf("write public key: %w", err)
	}
	return pubLine, true, nil
}

type ConfirmHostKeyFunc func(hostname string, fingerprint string) (bool, error)

func InstallPublicKey(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	password string,
	keyPath string,
	pubKeyLine string,
	knownHostsPath string,
	confirmFn ConfirmHostKeyFunc,
) error {
	pwAuth := []ssh.AuthMethod{
		ssh.Password(password),
		ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			if len(questions) == 1 && len(echos) == 1 && !echos[0] {
				return []string{password}, nil
			}
			return nil, nil
		}),
	}
	client, err := dialSSH(ctx, hostname, port, user, pwAuth, knownHostsPath, confirmFn, true)
	if err != nil {
		return fmt.Errorf("initial password login failed: %w", err)
	}
	defer func() { _ = client.Close() }()

	sess, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("create SSH session: %w", err)
	}
	defer func() { _ = sess.Close() }()

	cmdCtx, cmdCancel := context.WithTimeout(ctx, 30*time.Second)
	defer cmdCancel()
	stopCancel := make(chan struct{})
	go func() {
		select {
		case <-cmdCtx.Done():
			_ = sess.Close()
			_ = client.Close()
		case <-stopCancel:
		}
	}()

	quotedKey := policy.ShellQuote(pubKeyLine)
	installCmd := fmt.Sprintf(
		"mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qxF -- %s ~/.ssh/authorized_keys || printf '%%s\\n' %s >> ~/.ssh/authorized_keys)",
		quotedKey, quotedKey,
	)
	out, runErr := sess.CombinedOutput(installCmd)
	close(stopCancel)
	if cmdCtx.Err() != nil {
		return fmt.Errorf("install public key timed out: %w", cmdCtx.Err())
	}
	if runErr != nil {
		return fmt.Errorf("install public key: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}

	// Verify key-only authentication works before completing onboarding.
	privBytes, err := os.ReadFile(keyPath) // #nosec G304 -- operator key path.
	if err != nil {
		return fmt.Errorf("read private key for verification: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(privBytes)
	if err != nil {
		return fmt.Errorf("parse private key for verification: %w", err)
	}
	verifyClient, err := dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, knownHostsPath, nil, false)
	if err != nil {
		return fmt.Errorf("key-only verification failed: %w", err)
	}
	_ = verifyClient.Close()
	return nil
}

func VerifyVaultLogin(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	password string,
	knownHostsPath string,
	confirmFn ConfirmHostKeyFunc,
) error {
	pwAuth := []ssh.AuthMethod{
		ssh.Password(password),
		ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			if len(questions) == 1 && len(echos) == 1 && !echos[0] {
				return []string{password}, nil
			}
			return nil, nil
		}),
	}
	client, err := dialSSH(ctx, hostname, port, user, pwAuth, knownHostsPath, confirmFn, true)
	if err != nil {
		return fmt.Errorf("login verification failed: %w", err)
	}
	_ = client.Close()
	return nil
}

func dialSSH(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	auth []ssh.AuthMethod,
	knownHostsPath string,
	confirmFn ConfirmHostKeyFunc,
	tofu bool,
) (*ssh.Client, error) {
	addr := net.JoinHostPort(hostname, strconv.Itoa(port))
	timeout := 10 * time.Second
	dialer := net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	setDeadline := func() {
		deadline := time.Now().Add(timeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = rawConn.SetDeadline(deadline)
	}

	var hostKeyCB ssh.HostKeyCallback
	if tofu {
		// Pause the socket deadline while waiting on interactive host-key confirmation
		// so reading the fingerprint never triggers a 10s i/o timeout.
		wrappedConfirm := confirmFn
		if confirmFn != nil {
			wrappedConfirm = func(h, fp string) (bool, error) {
				_ = rawConn.SetDeadline(time.Time{})
				ok, cErr := confirmFn(h, fp)
				setDeadline()
				return ok, cErr
			}
		}
		hostKeyCB, err = trustOnFirstUseCallback(knownHostsPath, wrappedConfirm)
	} else {
		hostKeyCB, err = knownhosts.New(knownHostsPath)
	}
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	setDeadline()
	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: hostKeyCB,
		Timeout:         timeout,
	})
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, chans, reqs), nil
}

func trustOnFirstUseCallback(knownHostsPath string, confirmFn ConfirmHostKeyFunc) (ssh.HostKeyCallback, error) {
	if err := os.MkdirAll(filepath.Dir(knownHostsPath), 0o700); err != nil {
		return nil, fmt.Errorf("create known_hosts directory: %w", err)
	}
	if _, err := os.Stat(knownHostsPath); errors.Is(err, os.ErrNotExist) {
		if writeErr := os.WriteFile(knownHostsPath, nil, 0o600); writeErr != nil {
			return nil, fmt.Errorf("create known_hosts file: %w", writeErr)
		}
	}
	existingCB, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts: %w", err)
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		cbErr := existingCB(hostname, remote, key)
		if cbErr == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if errors.As(cbErr, &keyErr) && len(keyErr.Want) > 0 {
			return errors.New("remote host key CHANGED and does not match known_hosts; aborting")
		}
		if confirmFn == nil {
			return errors.New("unknown host key and no interactive confirmation callback available")
		}
		ok, err := confirmFn(hostname, ssh.FingerprintSHA256(key))
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("host key not trusted by user")
		}
		line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
		needsNewline := false
		if existingBytes, readErr := os.ReadFile(knownHostsPath); readErr == nil && len(existingBytes) > 0 && existingBytes[len(existingBytes)-1] != '\n' { // #nosec G304 -- operator known_hosts path.
			needsNewline = true
		}
		f, err := os.OpenFile(knownHostsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- operator known_hosts path.
		if err != nil {
			return fmt.Errorf("open known_hosts: %w", err)
		}
		defer func() { _ = f.Close() }()
		if needsNewline {
			if _, err = fmt.Fprintln(f); err != nil {
				return fmt.Errorf("append known_hosts newline: %w", err)
			}
		}
		if _, err = fmt.Fprintln(f, line); err != nil {
			return fmt.Errorf("append known_hosts: %w", err)
		}
		return nil
	}, nil
}
