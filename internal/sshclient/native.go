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
)

type NativeRunner struct {
	ConnectTimeout time.Duration
}

func (n *NativeRunner) Run(ctx context.Context, host config.HostConfig, cmd string, maxBytes int64) (RunResult, error) {
	hostKeyCallback, err := knownhosts.New(host.KnownHosts)
	if err != nil {
		return RunResult{}, &ClientError{PublicMsg: "SSH host key verification file could not be loaded", Err: err}
	}

	timeout := n.ConnectTimeout
	if timeout <= 0 {
		timeout = config.DefaultConnectTimeout
	}

	authMethods, closers, err := buildAuthMethods(host, timeout)
	if err != nil {
		return RunResult{}, err
	}
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	if len(authMethods) == 0 {
		return RunResult{}, &ClientError{PublicMsg: "no SSH key or agent authentication method available"}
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

func buildAuthMethods(host config.HostConfig, timeout time.Duration) ([]ssh.AuthMethod, []net.Conn, error) {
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
		keyBytes, err := os.ReadFile(host.KeyPath)
		if err != nil {
			if len(methods) == 0 {
				return nil, conns, &ClientError{PublicMsg: "SSH private key could not be read", Err: err}
			}
		} else {
			signer, err := ssh.ParsePrivateKey(keyBytes)
			if err != nil {
				if len(methods) == 0 {
					return nil, conns, &ClientError{PublicMsg: "SSH private key could not be parsed (use ssh-agent for passphrase-protected keys)", Err: err}
				}
			} else {
				methods = append(methods, ssh.PublicKeys(signer))
			}
		}
	}

	return methods, conns, nil
}
