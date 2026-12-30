package sshclient

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"rlog/internal/config"
	"rlog/internal/vault"
)

type NativeRunner struct {
	ConnectTimeout time.Duration
	Vault          vault.Store
}

func (n *NativeRunner) Run(ctx context.Context, host config.HostConfig, cmd string, maxBytes int64) (RunResult, error) {
	hostKeyCallback, err := knownhosts.New(host.KnownHosts)
	if err != nil {
		return RunResult{}, &ClientError{PublicMsg: "SSH known_hosts could not be loaded (run \"rlog add\" to trust the host)", Err: err}
	}

	timeout := n.ConnectTimeout
	if timeout <= 0 {
		timeout = config.DefaultConnectTimeout
	}

	authMethods, closers, err := buildAuthMethods(host, timeout, n.Vault)
	if err != nil {
		return RunResult{}, err
	}
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	if len(authMethods) == 0 {
		msg := "no SSH key or agent authentication method available (run \"rlog add\", set key_path, or start ssh-agent)"
		if host.UseAgent && host.KeyPath == "" && !host.UseKeyring {
			msg = "ssh-agent is not running or unreachable (start ssh-agent / set SSH_AUTH_SOCK, or configure key_path)"
		}
		return RunResult{}, &ClientError{PublicMsg: msg}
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
		return RunResult{}, &ClientError{PublicMsg: "SSH connection failed", Err: err}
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
		if ctx.Err() != nil {
			return RunResult{}, &ClientError{PublicMsg: "SSH connection timed out", Err: ctx.Err()}
		}
		return RunResult{}, &ClientError{PublicMsg: "SSH authentication or handshake failed", Err: err}
	}
	_ = rawConn.SetDeadline(time.Time{})
	client := ssh.NewClient(sshConn, chans, reqs)
	defer func() { _ = client.Close() }()

	session, err := client.NewSession()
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
	abortConn := func() {
		// Set an immediate deadline and close rawConn so cancellation never blocks
		// trying to write SIGTERM on a stalled or blackholed TCP socket.
		_ = rawConn.SetDeadline(time.Now())
		_ = session.Close()
		_ = client.Close()
		_ = rawConn.Close()
	}
	go func() {
		select {
		case <-ctx.Done():
			abortConn()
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
			abortConn()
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

func buildAuthMethods(host config.HostConfig, timeout time.Duration, store vault.Store) ([]ssh.AuthMethod, []net.Conn, error) {
	var methods []ssh.AuthMethod
	var conns []net.Conn

	if host.UseAgent {
		conn, err := dialAgent(timeout)
		if err == nil {
			conns = append(conns, conn)
			ag := agent.NewClient(conn)
			methods = append(methods, ssh.PublicKeysCallback(ag.Signers))
		}
	}

	if host.KeyPath != "" {
		// #nosec G304 -- key path is configured by the operator in config.yaml.
		keyBytes, err := os.ReadFile(host.KeyPath)
		if err != nil {
			if len(methods) == 0 && !host.UseKeyring {
				return nil, conns, &ClientError{PublicMsg: "SSH private key could not be read", Err: err}
			}
		} else {
			signer, err := ssh.ParsePrivateKey(keyBytes)
			if err != nil {
				if len(methods) == 0 && !host.UseKeyring {
					return nil, conns, &ClientError{PublicMsg: "SSH private key could not be parsed (use ssh-agent for passphrase-protected keys)", Err: err}
				}
			} else {
				methods = append(methods, ssh.PublicKeys(signer))
			}
		}
	}

	if host.UseKeyring {
		if store == nil {
			if len(methods) == 0 {
				return nil, conns, &ClientError{PublicMsg: "OS vault is not configured"}
			}
		} else {
			secret, err := store.Get(host.Alias, host.User)
			if err != nil {
				if len(methods) == 0 {
					return nil, conns, &ClientError{PublicMsg: "OS vault credential could not be loaded (run \"rlog add --auth vault\")", Err: err}
				}
			} else if secret != "" {
				methods = append(methods, ssh.Password(secret))
				methods = append(methods, ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
					if len(questions) == 1 && len(echos) == 1 && !echos[0] {
						return []string{secret}, nil
					}
					return nil, nil
				}))
			}
		}
	}

	return methods, conns, nil
}
