package sshclient

import (
	"bytes"
	"context"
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
	msgRejectedInMCP   = "saved password was rejected by the server; update it with \"rlog add\" and restart your AI app"
	msgPuttyKeyConvert = "PuTTY/WinSCP .ppk keys are not supported; export the key in OpenSSH format with PuTTYgen"
)

var errPasswordAlreadyTried = errors.New("password already tried for this connection")

type NativeRunner struct {
	ConnectTimeout        time.Duration
	Vault                 vault.Store
	RejectFailedPasswords bool

	mu                sync.Mutex
	rejectedPasswords map[string]bool
}

func rejectedKey(alias, user string) string {
	return fmt.Sprintf("%d:%s:%d:%s", len(alias), alias, len(user), user)
}

func (n *NativeRunner) isPasswordRejected(alias, user string) bool {
	if !n.RejectFailedPasswords {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rejectedPasswords[rejectedKey(alias, user)]
}

func (n *NativeRunner) markPasswordRejected(alias, user string) {
	if !n.RejectFailedPasswords {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.rejectedPasswords == nil {
		n.rejectedPasswords = make(map[string]bool)
	}
	n.rejectedPasswords[rejectedKey(alias, user)] = true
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
	if host.UseKeyring && n.isPasswordRejected(host.Alias, host.User) {
		return nil, &ClientError{PublicMsg: msgRejectedInMCP, AuthFailed: true}
	}

	hostKeyCallback, err := knownhosts.New(host.KnownHosts)
	if err != nil {
		return nil, &ClientError{PublicMsg: "SSH known_hosts could not be loaded (run \"rlog add\" to trust the host)", Err: err}
	}

	timeout := n.ConnectTimeout
	if timeout <= 0 {
		timeout = config.DefaultConnectTimeout
	}

	authMethods, closers, usedVaultPassword, err := buildAuthMethods(host, timeout, n.Vault)
	if err != nil {
		return nil, err
	}
	closeAll := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}
	if len(authMethods) == 0 {
		closeAll()
		msg := "no SSH key or agent authentication method available (run \"rlog add\", set key_path, or start ssh-agent)"
		if host.UseAgent && host.KeyPath == "" && !host.UseKeyring && !host.UseVaultKey {
			msg = "ssh-agent is not running or unreachable (start ssh-agent / set SSH_AUTH_SOCK, or configure key_path)"
		}
		return nil, &ClientError{PublicMsg: msg}
	}

	clientCfg := &ssh.ClientConfig{
		User:            host.User,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(host.Hostname, strconv.Itoa(host.Port))
	dialer := net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		closeAll()
		return nil, &ClientError{PublicMsg: "SSH connection failed", Err: err}
	}

	// Apply handshake deadline because ssh.NewClientConn ignores clientCfg.Timeout.
	hsDeadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(hsDeadline) {
		hsDeadline = ctxDeadline
	}
	_ = rawConn.SetDeadline(hsDeadline)

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, clientCfg)
	if err != nil {
		_ = rawConn.Close()
		closeAll()
		if ctx.Err() != nil {
			return nil, &ClientError{PublicMsg: "SSH connection timed out", Err: ctx.Err()}
		}
		if strings.Contains(err.Error(), "unable to authenticate") || errors.Is(err, errPasswordAlreadyTried) {
			if usedVaultPassword && n.RejectFailedPasswords {
				n.markPasswordRejected(host.Alias, host.User)
				return nil, &ClientError{PublicMsg: msgRejectedInMCP, AuthFailed: true, Err: err}
			}
			return nil, &ClientError{PublicMsg: "SSH authentication failed", AuthFailed: true, Err: err}
		}
		return nil, &ClientError{PublicMsg: "SSH authentication or handshake failed", Err: err}
	}
	_ = rawConn.SetDeadline(time.Time{})

	return &NativeSession{
		client:  ssh.NewClient(sshConn, chans, reqs),
		rawConn: rawConn,
		closers: closers,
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
	// Set an immediate deadline and close rawConn so cancellation never blocks
	// trying to write SIGTERM on a stalled or blackholed TCP socket.
	_ = s.rawConn.SetDeadline(time.Now())
	_ = s.Close()
}

func (s *NativeSession) Run(ctx context.Context, cmd string, maxBytes int64) (RunResult, error) {
	if s.aborted.Load() {
		return RunResult{}, &ClientError{PublicMsg: "SSH connection was closed"}
	}

	session, err := s.client.NewSession()
	if err != nil {
		return RunResult{}, &ClientError{PublicMsg: "SSH session creation failed", Err: err}
	}
	defer func() { _ = session.Close() }()

	stdoutPipe, err := session.StdoutPipe()
	if err != nil {
		return RunResult{}, &ClientError{PublicMsg: "SSH stdout pipe failed", Err: err}
	}
	stderrPipe, err := session.StderrPipe()
	if err != nil {
		return RunResult{}, &ClientError{PublicMsg: "SSH stderr pipe failed", Err: err}
	}

	if err := session.Start(cmd); err != nil {
		return RunResult{}, &ClientError{PublicMsg: "SSH command start failed", Err: err}
	}

	var truncAborted atomic.Bool
	stopCancel := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = session.Close()
			s.abortConn()
		case <-stopCancel:
		}
	}()
	defer close(stopCancel)

	var (
		wg        sync.WaitGroup
		stdoutStr string
		stderrStr string
		truncated bool
		stdoutErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		stdoutStr, truncated, stdoutErr = readLimited(stdoutPipe, maxBytes)
		if truncated {
			truncAborted.Store(true)
			_ = session.Close()
			s.abortConn()
		}
	}()
	go func() {
		defer wg.Done()
		stderrStr = readLimitedAndDrain(stderrPipe, 8192)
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
		return RunResult{}, &ClientError{PublicMsg: "remote command timed out", Err: ctx.Err()}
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

func OneShotPasswordAuth(secret string) []ssh.AuthMethod {
	var tried atomic.Bool
	return []ssh.AuthMethod{
		ssh.PasswordCallback(func() (string, error) {
			if !tried.CompareAndSwap(false, true) {
				return "", errPasswordAlreadyTried
			}
			return secret, nil
		}),
		ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			if len(questions) != 1 || len(echos) != 1 || echos[0] {
				return nil, nil
			}
			if !tried.CompareAndSwap(false, true) {
				return nil, errPasswordAlreadyTried
			}
			return []string{secret}, nil
		}),
	}
}

func isOverrideUser(host config.HostConfig) bool {
	return host.DefaultUser != "" && host.User != host.DefaultUser
}

func buildAuthMethods(host config.HostConfig, timeout time.Duration, store vault.Store) ([]ssh.AuthMethod, []net.Conn, bool, error) {
	var (
		methods           []ssh.AuthMethod
		conns             []net.Conn
		ownSigners        []ssh.Signer
		agentClient       agent.ExtendedAgent
		keyNeedsAgent     bool
		usedVaultPassword bool
	)

	if host.UseVaultKey {
		if store == nil {
			return nil, conns, false, &ClientError{PublicMsg: "OS vault is not configured"}
		}
		privPEM, err := store.GetKind(host.Alias, host.User, vault.KindSSHKey)
		if err != nil {
			if errors.Is(err, vault.ErrNotFound) && isOverrideUser(host) {
				return nil, conns, false, &ClientError{
					PublicMsg: fmt.Sprintf("no saved SSH key for user %q on host %q; add a separate host entry for that user", host.User, host.Alias),
					Err:       err,
				}
			}
			return nil, conns, false, &ClientError{PublicMsg: "OS vault SSH key could not be loaded (run \"rlog add --auth ssh\")", Err: err}
		}
		signer, err := ssh.ParsePrivateKey([]byte(privPEM))
		if err != nil {
			return nil, conns, false, &ClientError{PublicMsg: "OS vault SSH key could not be parsed", Err: err}
		}
		ownSigners = append(ownSigners, signer)
	}

	if host.KeyPath != "" {
		// #nosec G304 -- key path is configured by the operator in config.yaml.
		keyBytes, err := os.ReadFile(host.KeyPath)
		switch {
		case err != nil:
			if !host.UseAgent && !host.UseKeyring && !host.UseVaultKey {
				return nil, conns, false, &ClientError{PublicMsg: "SSH private key could not be read", Err: err}
			}
		case bytes.HasPrefix(bytes.TrimSpace(keyBytes), []byte(puttyKeyHeader)):
			return nil, conns, false, &ClientError{PublicMsg: msgPuttyKeyConvert}
		default:
			signer, parseErr := ssh.ParsePrivateKey(keyBytes)
			if parseErr != nil {
				var passErr *ssh.PassphraseMissingError
				if errors.As(parseErr, &passErr) {
					var phrase string
					if store != nil {
						phrase, _ = store.GetKind(host.Alias, host.User, vault.KindPassphrase)
					}
					if phrase != "" {
						signer, parseErr = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(phrase))
						if parseErr != nil {
							return nil, conns, false, &ClientError{PublicMsg: "SSH key passphrase from OS vault was rejected", Err: parseErr}
						}
						ownSigners = append(ownSigners, signer)
					} else {
						keyNeedsAgent = true
					}
				} else if !host.UseAgent && !host.UseKeyring && !host.UseVaultKey {
					return nil, conns, false, &ClientError{PublicMsg: "SSH private key could not be parsed", Err: parseErr}
				}
			} else {
				ownSigners = append(ownSigners, signer)
			}
		}
	}

	if host.UseAgent || keyNeedsAgent {
		conn, err := dialAgent(timeout)
		if err == nil {
			conns = append(conns, conn)
			agentClient = agent.NewClient(conn)
		} else if keyNeedsAgent && len(ownSigners) == 0 && !host.UseKeyring {
			return nil, conns, false, &ClientError{
				PublicMsg: "SSH private key is passphrase-protected (save passphrase with \"rlog add --key\" or load it in ssh-agent)",
				Err:       err,
			}
		}
	}

	// Go's x/crypto/ssh tries only the first auth method of each type, so combine
	// own keys (first, to stay under server MaxAuthTries) and agent keys into one callback.
	if len(ownSigners) > 0 || agentClient != nil {
		localSigners := ownSigners
		ag := agentClient
		methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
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
			if len(methods) == 0 {
				return nil, conns, false, &ClientError{PublicMsg: "OS vault is not configured"}
			}
		} else {
			secret, err := store.GetKind(host.Alias, host.User, vault.KindPassword)
			if err != nil {
				if len(methods) == 0 {
					if errors.Is(err, vault.ErrNotFound) && isOverrideUser(host) {
						return nil, conns, false, &ClientError{
							PublicMsg: fmt.Sprintf("no saved password for user %q on host %q; add a separate host entry for that user", host.User, host.Alias),
							Err:       err,
						}
					}
					return nil, conns, false, &ClientError{PublicMsg: "OS vault credential could not be loaded (run \"rlog add\")", Err: err}
				}
			} else if secret != "" {
				methods = append(methods, OneShotPasswordAuth(secret)...)
				usedVaultPassword = true
			}
		}
	}

	return methods, conns, usedVaultPassword, nil
}
