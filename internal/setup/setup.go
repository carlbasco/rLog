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
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"rlog/internal/config"
	"rlog/internal/policy"
	"rlog/internal/sshclient"
)

const (
	puttyKeyHeader       = "PuTTY-User-Key-File-"
	restrictedKeyOptions = "no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding"
)

type ConfirmHostKeyFunc = sshclient.ConfirmHostKeyFunc

type ExecFunc func(ctx context.Context, cmd string) (stdout, stderr string, err error)

type Timeouts struct {
	Connect time.Duration
	Cmd     time.Duration
}

func (t Timeouts) connect() time.Duration {
	if t.Connect > 0 {
		return t.Connect
	}
	return config.DefaultConnectTimeout
}

func (t Timeouts) cmd() time.Duration {
	if t.Cmd > 0 {
		return t.Cmd
	}
	return config.DefaultCmdTimeout
}

type Client struct {
	sshClient  *ssh.Client
	rawConn    net.Conn
	closers    []net.Conn
	cmdTimeout time.Duration
	closeOnce  sync.Once
}

func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.sshClient != nil {
			err = c.sshClient.Close()
		}
		if c.rawConn != nil {
			_ = c.rawConn.Close()
		}
		for _, cl := range c.closers {
			_ = cl.Close()
		}
	})
	return err
}

func (c *Client) Exec(ctx context.Context, cmd string) (stdout, stderr string, err error) {
	cmdTimeout := c.cmdTimeout
	if cmdTimeout <= 0 {
		cmdTimeout = config.DefaultCmdTimeout
	}
	cmdCtx, cmdCancel := context.WithTimeout(ctx, cmdTimeout)
	defer cmdCancel()

	stopCancel := make(chan struct{})
	var sessMu sync.Mutex
	var activeSess *ssh.Session
	go func() {
		select {
		case <-cmdCtx.Done():
			if c.rawConn != nil {
				_ = c.rawConn.SetDeadline(time.Now())
				_ = c.rawConn.Close()
			}
			sessMu.Lock()
			sess := activeSess
			sessMu.Unlock()
			if sess != nil {
				_ = sess.Close()
			}
		case <-stopCancel:
		}
	}()
	defer close(stopCancel)

	sess, err := c.sshClient.NewSession()
	if err != nil {
		if cmdCtx.Err() != nil {
			return "", "", fmt.Errorf("command timed out after %s (cmd_timeout in config.yaml): %w", cmdTimeout, cmdCtx.Err())
		}
		return "", "", err
	}
	sessMu.Lock()
	activeSess = sess
	sessMu.Unlock()
	defer func() { _ = sess.Close() }()

	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf
	runErr := sess.Run(cmd)
	if cmdCtx.Err() != nil {
		return outBuf.String(), errBuf.String(), fmt.Errorf("command timed out after %s (cmd_timeout in config.yaml): %w", cmdTimeout, cmdCtx.Err())
	}
	return outBuf.String(), errBuf.String(), runErr
}

type PathCheckResult struct {
	Original            string
	Expanded            string
	Resolved            string
	HasPlaceholder      bool
	PlaceholderMismatch bool
	Symlinked           bool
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
	timeouts Timeouts,
) (*Client, error) {
	methods, _ := sshclient.OneShotPasswordAuth(password)
	return dialSSH(ctx, hostname, port, user, methods, nil, knownHostsPath, expectedFP, confirmFn, true, timeouts)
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
	timeouts Timeouts,
) (*Client, error) {
	return dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil, knownHostsPath, expectedFP, confirmFn, true, timeouts)
}

func DialAgent(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	knownHostsPath string,
	expectedFP string,
	confirmFn ConfirmHostKeyFunc,
	timeouts Timeouts,
) (*Client, error) {
	conn, err := sshclient.DialAgent(timeouts.connect())
	if err != nil {
		return nil, fmt.Errorf("connect to ssh-agent: %w", err)
	}
	ag := agent.NewClient(conn)
	return dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeysCallback(ag.Signers)}, []net.Conn{conn}, knownHostsPath, expectedFP, confirmFn, true, timeouts)
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], "\r")
		if strings.TrimSpace(line) != "" {
			return line
		}
	}
	return ""
}

func VerifyRemotePaths(ctx context.Context, execFn ExecFunc, rawPaths []string, alias, user string) (string, []PathCheckResult, error) {
	homeOut, _, err := execFn(ctx, `printf '%s\n' "$HOME"`)
	if err != nil {
		return "", nil, fmt.Errorf("query remote home directory: %w", err)
	}
	remoteHome := strings.TrimSpace(lastNonEmptyLine(homeOut))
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
		out, errOut, runErr := execFn(ctx, "realpath -e -- "+quoted)
		if runErr != nil {
			msg := strings.TrimSpace(errOut)
			if msg == "" {
				msg = strings.TrimSpace(out)
			}
			if msg == "" {
				msg = runErr.Error()
			}
			return "", nil, fmt.Errorf("path %q does not exist or cannot be accessed: %s", expanded, msg)
		}
		resolved := lastNonEmptyLine(out)
		if resolved == "" || strings.ContainsAny(resolved, "\r\n") {
			return "", nil, fmt.Errorf("path %q resolved to an unexpected value", expanded)
		}
		if _, _, err = execFn(ctx, "test -r "+policy.ShellQuote(resolved)); err != nil {
			return "", nil, fmt.Errorf("path %q is not readable by user %q", resolved, user)
		}
		cleanedExpanded := path.Clean(expanded)
		cleanedResolved := path.Clean(resolved)
		results = append(results, PathCheckResult{
			Original:            raw,
			Expanded:            cleanedExpanded,
			Resolved:            cleanedResolved,
			HasPlaceholder:      hasPlaceholder,
			PlaceholderMismatch: hasPlaceholder && cleanedExpanded != cleanedResolved,
			Symlinked:           cleanedExpanded != cleanedResolved,
		})
	}
	return remoteHome, results, nil
}

func InstallVaultPublicKey(
	ctx context.Context,
	pwClient *Client,
	hostname string,
	port int,
	user string,
	signer ssh.Signer,
	restrictedPubLine string,
	keyBlob string,
	knownHostsPath string,
	timeouts Timeouts,
) (maybeInstalled bool, err error) {
	quotedLine := policy.ShellQuote(restrictedPubLine)
	quotedBlob := policy.ShellQuote(keyBlob)
	installCmd := fmt.Sprintf(
		"mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qF -- %s ~/.ssh/authorized_keys || (([ -s ~/.ssh/authorized_keys ] && [ -n \"$(tail -c1 ~/.ssh/authorized_keys)\" ] && printf '\\n' >> ~/.ssh/authorized_keys || true) && printf '%%s\\n' %s >> ~/.ssh/authorized_keys))",
		quotedBlob, quotedLine,
	)
	if out, errOut, runErr := pwClient.Exec(ctx, installCmd); runErr != nil {
		msg := strings.TrimSpace(errOut)
		if msg == "" {
			msg = strings.TrimSpace(out)
		}
		dropped := errors.Is(runErr, context.DeadlineExceeded) || errors.Is(runErr, context.Canceled) || strings.Contains(runErr.Error(), "closed") || strings.Contains(runErr.Error(), "EOF")
		return dropped, fmt.Errorf("install public key: %w (%s)", runErr, msg)
	}

	verifyClient, dialErr := dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil, knownHostsPath, "", nil, false, timeouts)
	if dialErr != nil {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), timeouts.cmd())
		_, _, rbErr := pwClient.Exec(rbCtx, removeAuthorizedKeyCmd(keyBlob))
		rbCancel()
		if rbErr != nil {
			return true, fmt.Errorf("key-only verification failed (%w); rollback of authorized_keys ALSO FAILED (%w) — remove key manually: %s", dialErr, rbErr, restrictedPubLine)
		}
		return false, fmt.Errorf("key-only verification failed (rolled back server key): %w", dialErr)
	}
	_ = verifyClient.Close()
	return false, nil
}

func removeAuthorizedKeyCmd(keyBlob string) string {
	quotedBlob := policy.ShellQuote(keyBlob)
	return fmt.Sprintf(
		`if [ -e ~/.ssh/authorized_keys ]; then ak=$(realpath -e ~/.ssh/authorized_keys) && dir=$(dirname "$ak") && tmp=$(mktemp "$dir/.rlog_ak.XXXXXX") && chmod 600 "$tmp" && awk -v k=%s '{ m=0; for (i=1; i<NF; i++) { if ($i " " $(i+1) == k) { m=1; break } } if (!m) print }' "$ak" > "$tmp" && mv "$tmp" "$ak" || { rm -f "$tmp"; exit 1; }; fi`,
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
	timeouts Timeouts,
) (alreadyRejected bool, err error) {
	client, err := dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil, knownHostsPath, "", nil, false, timeouts)
	if err != nil {
		if isAuthRejection(err) {
			return true, nil
		}
		return false, fmt.Errorf("cannot reach server to remove SSH key: %w", err)
	}
	out, errOut, runErr := client.Exec(ctx, removeAuthorizedKeyCmd(keyBlob))
	_ = client.Close()
	if runErr != nil {
		msg := strings.TrimSpace(errOut)
		if msg == "" {
			msg = strings.TrimSpace(out)
		}
		return false, fmt.Errorf("failed to remove key from authorized_keys: %w (%s)", runErr, msg)
	}

	verifyClient, verifyErr := dialSSH(ctx, hostname, port, user, []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil, knownHostsPath, "", nil, false, timeouts)
	if verifyErr == nil {
		_ = verifyClient.Close()
		return false, errors.New("server still accepts the removed SSH key")
	}
	if !isAuthRejection(verifyErr) {
		return false, fmt.Errorf("could not verify key removal: %w", verifyErr)
	}
	return false, nil
}

func dialSSH(
	ctx context.Context,
	hostname string,
	port int,
	user string,
	auth []ssh.AuthMethod,
	closers []net.Conn,
	knownHostsPath string,
	expectedFP string,
	confirmFn ConfirmHostKeyFunc,
	tofu bool,
	timeouts Timeouts,
) (*Client, error) {
	closeClosers := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}
	addr := net.JoinHostPort(hostname, strconv.Itoa(port))
	connectTimeout := timeouts.connect()
	cmdTimeout := timeouts.cmd()

	var excludeKeyType string
	var algos []string
	var firstFPMismatch error

	for attempt := 0; attempt < 8; attempt++ {
		dialer := net.Dialer{Timeout: connectTimeout}
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			closeClosers()
			if ctx.Err() != nil {
				return nil, fmt.Errorf("connection timed out after %s (connect_timeout in config.yaml): %w", connectTimeout, ctx.Err())
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return nil, fmt.Errorf("connection timed out after %s (connect_timeout in config.yaml): %w", connectTimeout, err)
			}
			return nil, err
		}
		setDeadline := func() {
			deadline := time.Now().Add(connectTimeout)
			if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
				deadline = ctxDeadline
			}
			_ = rawConn.SetDeadline(deadline)
		}

		probe, _ := sshclient.ProbeKnownHosts(knownHostsPath, addr, rawConn.RemoteAddr())
		if attempt == 0 {
			algos = sshclient.HostKeyAlgorithmsFromProbe(probe)
		} else if excludeKeyType != "" {
			algos = sshclient.ExcludeKeyTypeAlgos(algos, excludeKeyType)
		}
		if len(algos) == 0 {
			_ = rawConn.Close()
			closeClosers()
			if firstFPMismatch != nil {
				return nil, firstFPMismatch
			}
			return nil, errors.New("server did not offer a host key matching --fingerprint")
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
			hostKeyCB, err = sshclient.TrustOnFirstUseCallback(knownHostsPath, expectedFP, wrappedConfirm, true)
		} else {
			hostKeyCB, err = knownhosts.New(knownHostsPath)
		}
		if err != nil {
			_ = rawConn.Close()
			closeClosers()
			return nil, err
		}

		setDeadline()
		stopHS := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				_ = rawConn.SetDeadline(time.Now())
				_ = rawConn.Close()
			case <-stopHS:
			}
		}()
		sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, &ssh.ClientConfig{
			User:              user,
			Auth:              auth,
			HostKeyCallback:   hostKeyCB,
			HostKeyAlgorithms: algos,
			Timeout:           connectTimeout,
		})
		close(stopHS)
		if err != nil {
			_ = rawConn.Close()
			if tofu && !probe.HasEntries && expectedFP != "" {
				if kt, ok := sshclient.IsFingerprintMismatch(err); ok {
					if firstFPMismatch == nil {
						firstFPMismatch = err
					}
					nextAlgos := sshclient.ExcludeKeyTypeAlgos(algos, kt)
					if len(nextAlgos) > 0 {
						excludeKeyType = kt
						continue
					}
				}
			}
			closeClosers()
			if firstFPMismatch != nil && sshclient.IsHostKeyAlgoMismatch(err) {
				return nil, firstFPMismatch
			}
			if probe.HasEntries && sshclient.IsHostKeyAlgoMismatch(err) {
				return nil, fmt.Errorf("remote host key type changed and no longer matches known_hosts: %w", err)
			}
			if ctx.Err() != nil {
				return nil, fmt.Errorf("connection timed out after %s (connect_timeout in config.yaml): %w", connectTimeout, ctx.Err())
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return nil, fmt.Errorf("SSH handshake timed out after %s (connect_timeout in config.yaml): %w", connectTimeout, err)
			}
			return nil, err
		}
		_ = rawConn.SetDeadline(time.Time{})
		return &Client{
			sshClient:  ssh.NewClient(sshConn, chans, reqs),
			rawConn:    rawConn,
			closers:    closers,
			cmdTimeout: cmdTimeout,
		}, nil
	}
	closeClosers()
	return nil, errors.New("host key negotiation exhausted retries")
}
