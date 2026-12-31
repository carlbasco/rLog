package sshclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"rlog/internal/config"
	"rlog/internal/vault"
)

const (
	puttyKeyHeader     = "PuTTY-User-Key-File-"
	msgPuttyKeyConvert = "PuTTY/WinSCP .ppk keys are not supported; export the key in OpenSSH format with PuTTYgen"
	msgCLIAuthFailed   = "SSH authentication failed (do not retry; run \"rlog add\")"
)

var errPasswordAlreadyTried = errors.New("password already tried for this connection")

type passwordState struct {
	rejected   bool
	incomplete int
	failedHost string
}

type NativeRunner struct {
	ConnectTimeout        time.Duration
	Vault                 vault.Store
	RejectFailedPasswords bool

	mu       sync.Mutex
	pwStates map[string]*passwordState
	pwSlots  map[string]chan struct{}
}

func passwordLatchKey(user, secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return fmt.Sprintf("%d:%s:%s", len(user), user, hex.EncodeToString(sum[:]))
}

func (n *NativeRunner) getPasswordSlot(key string) chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pwSlots == nil {
		n.pwSlots = make(map[string]chan struct{})
	}
	ch, ok := n.pwSlots[key]
	if !ok {
		ch = make(chan struct{}, 1)
		n.pwSlots[key] = ch
	}
	return ch
}

func (n *NativeRunner) checkPasswordBlocked(key string) (string, bool) {
	if !n.RejectFailedPasswords || key == "" {
		return "", false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.pwStates[key]
	if st == nil {
		return "", false
	}
	if st.rejected {
		return fmt.Sprintf("saved password was rejected on host %q; update it with \"rlog add\"", st.failedHost), true
	}
	if st.incomplete >= 2 {
		return fmt.Sprintf("login did not finish on host %q after two attempts; check the server and update with \"rlog add\" if needed", st.failedHost), true
	}
	return "", false
}

func (n *NativeRunner) recordPasswordOutcome(key, hostAlias string, rejected, success bool) {
	if !n.RejectFailedPasswords || key == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pwStates == nil {
		n.pwStates = make(map[string]*passwordState)
	}
	st := n.pwStates[key]
	if st == nil {
		st = &passwordState{}
		n.pwStates[key] = st
	}
	switch {
	case success:
		st.incomplete = 0
	case rejected:
		st.rejected = true
		st.failedHost = hostAlias
	default:
		st.incomplete++
		st.failedHost = hostAlias
	}
}

func (n *NativeRunner) Run(ctx context.Context, host config.HostConfig, cmd string, maxBytes int64) (RunResult, error) {
	sess, err := n.OpenSession(ctx, host)
	if err != nil {
		return RunResult{}, err
	}
	defer func() { _ = sess.Close() }()
	return sess.Run(ctx, cmd, maxBytes)
}

func (n *NativeRunner) OpenSession(ctx context.Context, host config.HostConfig) (Session, error) {
	hostKeyCallback, err := knownhosts.New(host.KnownHosts)
	if err != nil {
		return nil, &ClientError{PublicMsg: "SSH known_hosts could not be loaded (run \"rlog add\" to trust the host)", Err: err}
	}

	timeout := n.ConnectTimeout
	if timeout <= 0 {
		timeout = config.DefaultConnectTimeout
	}

	authRes, err := buildAuthMethods(ctx, host, timeout, n.Vault)
	if err != nil {
		return nil, err
	}
	closeAll := func() {
		for _, c := range authRes.conns {
			_ = c.Close()
		}
	}
	if len(authRes.methods) == 0 {
		closeAll()
		msg := "no SSH key or agent authentication method available (run \"rlog add\", set key_path, or start ssh-agent)"
		if host.UseAgent && host.KeyPath == "" && !host.UseKeyring && !host.UseVaultKey {
			msg = "ssh-agent is not running or unreachable (start ssh-agent / set SSH_AUTH_SOCK, or configure key_path)"
		}
		return nil, &ClientError{PublicMsg: msg}
	}

	pwKey := ""
	if authRes.usedVaultPassword {
		pwKey = passwordLatchKey(host.User, authRes.vaultSecret)
		if msg, blocked := n.checkPasswordBlocked(pwKey); blocked {
			closeAll()
			return nil, &ClientError{PublicMsg: msg, AuthFailed: true}
		}
	}

	addr := net.JoinHostPort(host.Hostname, strconv.Itoa(host.Port))
	dialer := net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		closeAll()
		if ctx.Err() != nil {
			return nil, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, fmt.Sprintf("SSH connection timed out after %s (connect_timeout in config.yaml)", timeout)), Err: ctx.Err()}
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, &ClientError{PublicMsg: fmt.Sprintf("SSH connection timed out after %s (connect_timeout in config.yaml)", timeout), Err: err}
		}
		return nil, &ClientError{PublicMsg: "SSH connection failed", Err: err}
	}

	if pwKey != "" && n.RejectFailedPasswords {
		slot := n.getPasswordSlot(pwKey)
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		case <-ctx.Done():
			_ = rawConn.Close()
			closeAll()
			return nil, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, fmt.Sprintf("SSH connection timed out after %s (connect_timeout in config.yaml)", timeout)), Err: ctx.Err()}
		}
		if msg, blocked := n.checkPasswordBlocked(pwKey); blocked {
			_ = rawConn.Close()
			closeAll()
			return nil, &ClientError{PublicMsg: msg, AuthFailed: true}
		}
	}

	probe, _ := ProbeKnownHosts(host.KnownHosts, addr, rawConn.RemoteAddr())
	hostKeyAlgos := HostKeyAlgorithmsFromProbe(probe)

	clientCfg := &ssh.ClientConfig{
		User:              host.User,
		Auth:              authRes.methods,
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: hostKeyAlgos,
		Timeout:           timeout,
	}

	// Apply handshake deadline after acquiring any password slot so queue wait
	// does not consume the handshake timeout.
	hsDeadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(hsDeadline) {
		hsDeadline = ctxDeadline
	}
	_ = rawConn.SetDeadline(hsDeadline)

	stopHS := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.SetDeadline(time.Now())
			_ = rawConn.Close()
		case <-stopHS:
		}
	}()
	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, clientCfg)
	close(stopHS)
	if err != nil {
		_ = rawConn.Close()
		closeAll()
		sent := authRes.passwordSent != nil && authRes.passwordSent.Load()
		isAuthErr := strings.Contains(err.Error(), "unable to authenticate") || errors.Is(err, errPasswordAlreadyTried)
		if probe.HasEntries && IsHostKeyAlgoMismatch(err) {
			return nil, &ClientError{PublicMsg: "SSH server host key type changed and no longer matches known_hosts", Err: err}
		}
		if sent && n.RejectFailedPasswords {
			if isAuthErr {
				n.recordPasswordOutcome(pwKey, host.Alias, true, false)
				msg, _ := n.checkPasswordBlocked(pwKey)
				return nil, &ClientError{PublicMsg: msg, AuthFailed: true, Err: err}
			}
			n.recordPasswordOutcome(pwKey, host.Alias, false, false)
		}
		if ctx.Err() != nil {
			return nil, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, fmt.Sprintf("SSH connection timed out after %s (connect_timeout in config.yaml)", timeout)), Err: ctx.Err()}
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, &ClientError{PublicMsg: fmt.Sprintf("SSH handshake timed out after %s (connect_timeout in config.yaml)", timeout), Err: err}
		}
		if isAuthErr {
			return nil, &ClientError{PublicMsg: msgCLIAuthFailed, AuthFailed: true, Err: err}
		}
		return nil, &ClientError{PublicMsg: "SSH authentication or handshake failed", Err: err}
	}
	if authRes.passwordSent != nil && authRes.passwordSent.Load() {
		n.recordPasswordOutcome(pwKey, host.Alias, false, true)
	}
	_ = rawConn.SetDeadline(time.Time{})

	return &NativeSession{
		client:  ssh.NewClient(sshConn, chans, reqs),
		rawConn: rawConn,
		closers: authRes.conns,
	}, nil
}

type NativeSession struct {
	client    *ssh.Client
	rawConn   net.Conn
	closers   []net.Conn
	closeOnce sync.Once
	aborted   atomic.Bool
}

func (s *NativeSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.client != nil {
			err = s.client.Close()
		}
		if s.rawConn != nil {
			_ = s.rawConn.Close()
		}
		for _, c := range s.closers {
			_ = c.Close()
		}
	})
	return err
}

func (s *NativeSession) abortConn() {
	s.aborted.Store(true)
	// Abort rawConn before closing channels so cancellation never stalls on CHANNEL_CLOSE.
	if s.rawConn != nil {
		_ = s.rawConn.SetDeadline(time.Now())
		_ = s.rawConn.Close()
	}
	_ = s.Close()
}

func (s *NativeSession) Run(ctx context.Context, cmd string, maxBytes int64) (RunResult, error) {
	if s.aborted.Load() {
		return RunResult{}, &ClientError{PublicMsg: "SSH connection was closed"}
	}
	if ctx.Err() != nil {
		return RunResult{}, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, "remote command timed out"), Err: ctx.Err()}
	}

	stopCancel := make(chan struct{})
	var sessMu sync.Mutex
	var activeSess *ssh.Session
	go func() {
		select {
		case <-ctx.Done():
			s.abortConn()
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

	session, err := s.client.NewSession()
	if err != nil {
		if ctx.Err() != nil {
			return RunResult{}, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, "remote command timed out"), Err: ctx.Err()}
		}
		return RunResult{}, &ClientError{PublicMsg: "SSH session creation failed", Err: err}
	}
	sessMu.Lock()
	activeSess = session
	sessMu.Unlock()
	defer func() { _ = session.Close() }()

	stdoutPipe, err := session.StdoutPipe()
	if err != nil {
		if ctx.Err() != nil {
			return RunResult{}, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, "remote command timed out"), Err: ctx.Err()}
		}
		return RunResult{}, &ClientError{PublicMsg: "SSH stdout pipe failed", Err: err}
	}
	stderrPipe, err := session.StderrPipe()
	if err != nil {
		if ctx.Err() != nil {
			return RunResult{}, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, "remote command timed out"), Err: ctx.Err()}
		}
		return RunResult{}, &ClientError{PublicMsg: "SSH stderr pipe failed", Err: err}
	}

	if err = session.Start(cmd); err != nil {
		if ctx.Err() != nil {
			return RunResult{}, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, "remote command timed out"), Err: ctx.Err()}
		}
		return RunResult{}, &ClientError{PublicMsg: "SSH command start failed", Err: err}
	}

	var (
		truncAborted atomic.Bool
		wg           sync.WaitGroup
		stdoutStr    string
		stderrStr    string
		truncated    bool
		stdoutErr    error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		stdoutStr, truncated, stdoutErr = readLimited(stdoutPipe, maxBytes)
		if truncated {
			truncAborted.Store(true)
			s.abortConn()
			_ = session.Close()
		}
	}()
	go func() {
		defer wg.Done()
		stderrStr = readStderrHeadTail(stderrPipe, 4096, 4096)
	}()

	wg.Wait()
	waitErr := session.Wait()

	if truncAborted.Load() {
		return RunResult{
			Stdout:    stdoutStr,
			Stderr:    stderrStr,
			Truncated: true,
			Bytes:     len(stdoutStr),
		}, nil
	}
	if ctx.Err() != nil {
		return RunResult{}, &ClientError{PublicMsg: FormatTimeoutMsg(ctx, "remote command timed out"), Err: ctx.Err()}
	}
	if stdoutErr != nil {
		return RunResult{}, &ClientError{PublicMsg: "failed reading remote stdout", Err: stdoutErr}
	}

	res := RunResult{
		Stdout:    stdoutStr,
		Stderr:    stderrStr,
		Truncated: false,
		Bytes:     len(stdoutStr),
	}
	if waitErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitStatus()
			return res, nil
		}
		return res, &ClientError{PublicMsg: "SSH command failed", Err: waitErr}
	}
	return res, nil
}

func OneShotPasswordAuth(secret string) ([]ssh.AuthMethod, *atomic.Bool) {
	var tried atomic.Bool
	sent := &atomic.Bool{}
	methods := []ssh.AuthMethod{
		ssh.PasswordCallback(func() (string, error) {
			if !tried.CompareAndSwap(false, true) {
				return "", errPasswordAlreadyTried
			}
			sent.Store(true)
			return secret, nil
		}),
		ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			if len(questions) != 1 || len(echos) != 1 || echos[0] {
				return nil, nil
			}
			if !tried.CompareAndSwap(false, true) {
				return nil, errPasswordAlreadyTried
			}
			sent.Store(true)
			return []string{secret}, nil
		}),
	}
	return methods, sent
}

func isOverrideUser(host config.HostConfig) bool {
	return host.DefaultUser != "" && host.User != host.DefaultUser
}

type authBuildResult struct {
	methods           []ssh.AuthMethod
	conns             []net.Conn
	usedVaultPassword bool
	vaultSecret       string
	passwordSent      *atomic.Bool
}

func buildAuthMethods(ctx context.Context, host config.HostConfig, timeout time.Duration, store vault.Store) (authBuildResult, error) {
	var (
		res           authBuildResult
		ownSigners    []ssh.Signer
		agentClient   agent.ExtendedAgent
		keyNeedsAgent bool
		keyReadErr    error
	)

	if host.UseVaultKey {
		if store == nil {
			return res, &ClientError{PublicMsg: "OS vault is not configured"}
		}
		privPEM, err := vault.GetKindCtx(ctx, store, host.Alias, host.User, vault.KindSSHKey)
		if err != nil {
			if ctx.Err() != nil {
				return res, &ClientError{PublicMsg: "OS vault timed out waiting for keychain unlock", Err: ctx.Err()}
			}
			if errors.Is(err, vault.ErrNotFound) && isOverrideUser(host) {
				return res, &ClientError{
					PublicMsg: fmt.Sprintf("no saved SSH key for user %q on host %q; add a separate host entry for that user", host.User, host.Alias),
					Err:       err,
				}
			}
			return res, &ClientError{PublicMsg: "OS vault SSH key could not be loaded (run \"rlog add --auth ssh\")", Err: err}
		}
		signer, err := ssh.ParsePrivateKey([]byte(privPEM))
		if err != nil {
			return res, &ClientError{PublicMsg: "OS vault SSH key could not be parsed", Err: err}
		}
		ownSigners = append(ownSigners, signer)
	}

	if host.KeyPath != "" {
		// #nosec G304 -- key path is configured by the operator in config.yaml.
		keyBytes, err := os.ReadFile(host.KeyPath)
		switch {
		case err != nil:
			if !host.UseAgent && !host.UseKeyring && !host.UseVaultKey {
				return res, &ClientError{PublicMsg: "SSH private key could not be read", Err: err}
			}
			keyReadErr = err
		case bytes.HasPrefix(bytes.TrimSpace(keyBytes), []byte(puttyKeyHeader)):
			return res, &ClientError{PublicMsg: msgPuttyKeyConvert}
		default:
			signer, parseErr := ssh.ParsePrivateKey(keyBytes)
			if parseErr != nil {
				var passErr *ssh.PassphraseMissingError
				switch {
				case errors.As(parseErr, &passErr):
					var phrase string
					if store != nil {
						var pGetErr error
						phrase, pGetErr = vault.GetKindCtx(ctx, store, host.Alias, host.User, vault.KindPassphrase)
						if pGetErr != nil && ctx.Err() != nil {
							return res, &ClientError{PublicMsg: "OS vault timed out waiting for keychain unlock", Err: ctx.Err()}
						}
						if phrase == "" && isOverrideUser(host) {
							phrase, pGetErr = vault.GetKindCtx(ctx, store, host.Alias, host.DefaultUser, vault.KindPassphrase)
							if pGetErr != nil && ctx.Err() != nil {
								return res, &ClientError{PublicMsg: "OS vault timed out waiting for keychain unlock", Err: ctx.Err()}
							}
						}
					}
					if phrase != "" {
						signer, parseErr = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(phrase))
						if parseErr != nil {
							return res, &ClientError{PublicMsg: "SSH key passphrase from OS vault was rejected", Err: parseErr}
						}
						ownSigners = append(ownSigners, signer)
					} else {
						keyNeedsAgent = true
					}
				case !host.UseAgent && !host.UseKeyring && !host.UseVaultKey:
					return res, &ClientError{PublicMsg: "SSH private key could not be parsed", Err: parseErr}
				default:
					keyReadErr = parseErr
				}
			} else {
				ownSigners = append(ownSigners, signer)
			}
		}
	}

	if host.UseAgent || keyNeedsAgent {
		conn, err := dialAgent(timeout)
		switch {
		case err == nil:
			res.conns = append(res.conns, conn)
			agentClient = agent.NewClient(conn)
		case keyNeedsAgent && len(ownSigners) == 0 && !host.UseKeyring:
			return res, &ClientError{
				PublicMsg: "SSH private key is passphrase-protected (save passphrase with \"rlog add --key\" or load it in ssh-agent)",
				Err:       err,
			}
		case keyReadErr != nil && len(ownSigners) == 0 && !host.UseKeyring && !host.UseVaultKey:
			return res, &ClientError{
				PublicMsg: "SSH private key could not be read or parsed and ssh-agent is unavailable",
				Err:       keyReadErr,
			}
		}
	}

	// Go's x/crypto/ssh tries only the first auth method of each type, so combine
	// own keys (first, to stay under server MaxAuthTries) and agent keys into one callback.
	if len(ownSigners) > 0 || agentClient != nil {
		localSigners := ownSigners
		ag := agentClient
		res.methods = append(res.methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			signers := append([]ssh.Signer(nil), localSigners...)
			if ag != nil {
				if agentKeys, err := ag.Signers(); err == nil {
					signers = append(signers, agentKeys...)
				}
			}
			return signers, nil
		}))
	}

	if host.UseKeyring {
		if store == nil {
			if len(res.methods) == 0 {
				return res, &ClientError{PublicMsg: "OS vault is not configured"}
			}
		} else {
			secret, err := vault.GetKindCtx(ctx, store, host.Alias, host.User, vault.KindPassword)
			if err != nil {
				if ctx.Err() != nil {
					return res, &ClientError{PublicMsg: "OS vault timed out waiting for keychain unlock", Err: ctx.Err()}
				}
				if len(res.methods) == 0 {
					if errors.Is(err, vault.ErrNotFound) && isOverrideUser(host) {
						return res, &ClientError{
							PublicMsg: fmt.Sprintf("no saved password for user %q on host %q; add a separate host entry for that user", host.User, host.Alias),
							Err:       err,
						}
					}
					return res, &ClientError{PublicMsg: "OS vault credential could not be loaded (run \"rlog add\")", Err: err}
				}
			} else if secret != "" {
				pwMethods, sent := OneShotPasswordAuth(secret)
				res.methods = append(res.methods, pwMethods...)
				res.usedVaultPassword = true
				res.vaultSecret = secret
				res.passwordSent = sent
			}
		}
	}

	return res, nil
}
