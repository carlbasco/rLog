package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"rlog/internal/policy"
	"rlog/internal/sshclient"
)

const (
	puttyKeyHeader       = "PuTTY-User-Key-File-"
	restrictedKeyOptions = "no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding"
)

type ConfirmHostKeyFunc func(hostname string, fingerprint string) (bool, error)

type PathCheckResult struct {
	Original            string
	Expanded            string
	Resolved            string
	HasPlaceholder      bool
	PlaceholderMismatch bool
}

func sanitizeLabelPart(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "host"
	}
	return b.String()
}

func GenerateVaultEd25519Key(alias string) (privPEM []byte, restrictedPubLine, keyBlob, label string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("encode SSH public key: %w", err)
	}
	localHost, _ := os.Hostname()
	if localHost == "" {
		localHost = "workstation"
	}
	label = "rlog:" + sanitizeLabelPart(alias) + "@" + sanitizeLabelPart(localHost)
	pemBlock, err := ssh.MarshalPrivateKey(priv, label)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("encode SSH private key: %w", err)
	}
	privPEM = pem.EncodeToMemory(pemBlock)
	keyBlob = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	restrictedPubLine = restrictedKeyOptions + " " + keyBlob + " " + label
	return privPEM, restrictedPubLine, keyBlob, label, nil
}

func PublicKeyBlobFromPEM(privPEM []byte) (ssh.Signer, string, error) {
	signer, err := ssh.ParsePrivateKey(privPEM)
	if err != nil {
		return nil, "", err
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

func InspectKeyFile(keyPath string) (needsPassphrase bool, keyBytes []byte, err error) {
	// #nosec G304 -- operator-supplied key path.
	keyBytes, err = os.ReadFile(keyPath)
	if err != nil {
		return false, nil, fmt.Errorf("read private key: %w", err)
	}
	if bytes.HasPrefix(bytes.TrimSpace(keyBytes), []byte(puttyKeyHeader)) {
		return false, nil, errors.New("PuTTY/WinSCP .ppk keys are not supported; export the key in OpenSSH format with PuTTYgen")
	}
	_, parseErr := ssh.ParsePrivateKey(keyBytes)
	if parseErr != nil {
		var passErr *ssh.PassphraseMissingError
		if errors.As(parseErr, &passErr) {
			return true, keyBytes, nil
		}
		return false, nil, fmt.Errorf("parse private key: %w", parseErr)
	}
	return false, keyBytes, nil
}

func ParseKeyBytes(keyBytes []byte, passphrase string) (ssh.Signer, error) {
	if passphrase == "" {
		return ssh.ParsePrivateKey(keyBytes)
	}
	return ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(passphrase))
}

func DialPassword(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	password string,
	knownHostsPath string,
	expectedFP string,
	confirmFn ConfirmHostKeyFunc,
) (*ssh.Client, error) {
	return dialSSH(ctx, hostname, port, user, sshclient.OneShotPasswordAuth(password), knownHostsPath, expectedFP, confirmFn, true)
}

func DialKey(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	signer ssh.Signer,
	knownHostsPath string,
	expectedFP string,
	confirmFn ConfirmHostKeyFunc,
) (*ssh.Client, error) {
	return dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, knownHostsPath, expectedFP, confirmFn, true)
}

func runRemoteCmd(ctx context.Context, client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()

	cmdCtx, cmdCancel := context.WithTimeout(ctx, 30*time.Second)
	defer cmdCancel()
	stopCancel := make(chan struct{})
	go func() {
		select {
		case <-cmdCtx.Done():
			_ = sess.Close()
		case <-stopCancel:
		}
	}()

	out, runErr := sess.CombinedOutput(cmd)
	close(stopCancel)
	if cmdCtx.Err() != nil {
		return "", cmdCtx.Err()
	}
	return string(out), runErr
}

func VerifyRemotePaths(ctx context.Context, client *ssh.Client, rawPaths []string, alias, user string) (string, []PathCheckResult, error) {
	homeOut, err := runRemoteCmd(ctx, client, `printf '%s' "$HOME"`)
	if err != nil {
		return "", nil, fmt.Errorf("query remote home directory: %w", err)
	}
	remoteHome := strings.TrimSpace(homeOut)
	if remoteHome != "" {
		remoteHome = path.Clean(remoteHome)
	}

	results := make([]PathCheckResult, 0, len(rawPaths))
	for _, raw := range rawPaths {
		hasPlaceholder := strings.Contains(raw, "{host}") || strings.Contains(raw, "{user}")
		expanded := strings.ReplaceAll(raw, "{host}", alias)
		if strings.Contains(expanded, "{user}") {
			if user == "" {
				return "", nil, fmt.Errorf("allowed path %q uses {user} but username is empty", raw)
			}
			expanded = strings.ReplaceAll(expanded, "{user}", user)
		}
		quoted := policy.ShellQuote(expanded)
		out, runErr := runRemoteCmd(ctx, client, "realpath -e -- "+quoted)
		if runErr != nil {
			msg := strings.TrimSpace(out)
			if msg == "" {
				msg = runErr.Error()
			}
			return "", nil, fmt.Errorf("path %q does not exist or cannot be accessed: %s", expanded, msg)
		}
		resolved := strings.TrimRight(out, "\r\n")
		if resolved == "" || strings.ContainsAny(resolved, "\r\n") {
			return "", nil, fmt.Errorf("path %q resolved to an unexpected value", expanded)
		}
		if _, err = runRemoteCmd(ctx, client, "test -r "+policy.ShellQuote(resolved)); err != nil {
			return "", nil, fmt.Errorf("path %q is not readable by user %q", resolved, user)
		}
		mismatch := hasPlaceholder && path.Clean(expanded) != path.Clean(resolved)
		results = append(results, PathCheckResult{
			Original:            raw,
			Expanded:            path.Clean(expanded),
			Resolved:            path.Clean(resolved),
			HasPlaceholder:      hasPlaceholder,
			PlaceholderMismatch: mismatch,
		})
	}
	return remoteHome, results, nil
}

func InstallVaultPublicKey(
	ctx context.Context,
	pwClient *ssh.Client,
	hostname string,
	port int,
	user string,
	signer ssh.Signer,
	restrictedPubLine string,
	keyBlob string,
	knownHostsPath string,
) error {
	quotedLine := policy.ShellQuote(restrictedPubLine)
	quotedBlob := policy.ShellQuote(keyBlob)
	installCmd := fmt.Sprintf(
		"mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qF -- %s ~/.ssh/authorized_keys || (([ -s ~/.ssh/authorized_keys ] && [ -n \"$(tail -c1 ~/.ssh/authorized_keys)\" ] && printf '\\n' >> ~/.ssh/authorized_keys || true) && printf '%%s\\n' %s >> ~/.ssh/authorized_keys))",
		quotedBlob, quotedLine,
	)
	if out, runErr := runRemoteCmd(ctx, pwClient, installCmd); runErr != nil {
		return fmt.Errorf("install public key: %w (%s)", runErr, strings.TrimSpace(out))
	}

	verifyClient, err := dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, knownHostsPath, "", nil, false)
	if err != nil {
		// Roll back the authorized_keys line using an uncanceled context so a
		// handshake timeout does not prevent cleanup.
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_, rbErr := runRemoteCmd(rbCtx, pwClient, removeAuthorizedKeyCmd(keyBlob))
		rbCancel()
		if rbErr != nil {
			return fmt.Errorf("key-only verification failed (%w); rollback of authorized_keys ALSO FAILED (%w) — remove key manually: %s", err, rbErr, restrictedPubLine)
		}
		return fmt.Errorf("key-only verification failed (rolled back server key): %w", err)
	}
	_ = verifyClient.Close()
	return nil
}

func removeAuthorizedKeyCmd(keyBlob string) string {
	quotedBlob := policy.ShellQuote(keyBlob)
	return fmt.Sprintf(
		`if [ -f ~/.ssh/authorized_keys ]; then tmp=$(mktemp ~/.ssh/.rlog_ak.XXXXXX) && chmod 600 "$tmp" && awk -v k=%s '{ m=0; for (i=1; i<NF; i++) { if ($i " " $(i+1) == k) { m=1; break } } if (!m) print }' ~/.ssh/authorized_keys > "$tmp" && mv "$tmp" ~/.ssh/authorized_keys || { rm -f "$tmp"; exit 1; }; fi`,
		quotedBlob,
	)
}

func isAuthRejection(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unable to authenticate")
}

func RemovePublicKey(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	signer ssh.Signer,
	keyBlob string,
	knownHostsPath string,
) error {
	client, err := dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, knownHostsPath, "", nil, false)
	if err != nil {
		if isAuthRejection(err) {
			return nil
		}
		return fmt.Errorf("cannot reach server to remove SSH key: %w", err)
	}
	out, runErr := runRemoteCmd(ctx, client, removeAuthorizedKeyCmd(keyBlob))
	_ = client.Close()
	if runErr != nil {
		return fmt.Errorf("failed to remove key from authorized_keys: %w (%s)", runErr, strings.TrimSpace(out))
	}

	verifyClient, verifyErr := dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, knownHostsPath, "", nil, false)
	if verifyErr == nil {
		_ = verifyClient.Close()
		return errors.New("server still accepts the removed SSH key")
	}
	if !isAuthRejection(verifyErr) {
		return fmt.Errorf("could not verify key removal: %w", verifyErr)
	}
	return nil
}

func dialSSH(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	auth []ssh.AuthMethod,
	knownHostsPath string,
	expectedFP string,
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
		wrappedConfirm := confirmFn
		if confirmFn != nil {
			wrappedConfirm = func(h, fp string) (bool, error) {
				_ = rawConn.SetDeadline(time.Time{})
				ok, cErr := confirmFn(h, fp)
				setDeadline()
				return ok, cErr
			}
		}
		hostKeyCB, err = trustOnFirstUseCallback(knownHostsPath, expectedFP, wrappedConfirm)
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

func trustOnFirstUseCallback(knownHostsPath, expectedFP string, confirmFn ConfirmHostKeyFunc) (ssh.HostKeyCallback, error) {
	var existingCB ssh.HostKeyCallback
	if _, err := os.Stat(knownHostsPath); err == nil {
		existingCB, err = knownhosts.New(knownHostsPath)
		if err != nil {
			return nil, fmt.Errorf("load known_hosts: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat known_hosts: %w", err)
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		actualFP := ssh.FingerprintSHA256(key)
		if existingCB != nil {
			cbErr := existingCB(hostname, remote, key)
			if cbErr == nil {
				if expectedFP != "" && actualFP != expectedFP {
					return fmt.Errorf("host key fingerprint mismatch: got %s, expected %s", actualFP, expectedFP)
				}
				return nil
			}
			var keyErr *knownhosts.KeyError
			if errors.As(cbErr, &keyErr) && len(keyErr.Want) > 0 {
				return errors.New("remote host key CHANGED and does not match known_hosts; aborting")
			}
		}
		if expectedFP != "" {
			if actualFP != expectedFP {
				return fmt.Errorf("host key fingerprint mismatch: got %s, expected %s", actualFP, expectedFP)
			}
		} else {
			if confirmFn == nil {
				return errors.New("unknown host key and no interactive confirmation callback available")
			}
			ok, err := confirmFn(hostname, actualFP)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("host key not trusted by user")
			}
		}
		if err := os.MkdirAll(filepath.Dir(knownHostsPath), 0o700); err != nil {
			return fmt.Errorf("create known_hosts directory: %w", err)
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
