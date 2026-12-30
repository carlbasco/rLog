package sshclient

import (
	"context"
	"errors"
	"io"
	"math"
	"time"

	"rlog/internal/config"
	"rlog/internal/vault"
)

// ClientError wraps an SSH transport error with a sanitized PublicMsg safe to
// return to MCP clients without leaking local key paths, known_hosts paths, or IPs.
type ClientError struct {
	PublicMsg  string
	AuthFailed bool
	Err        error
}

func (e *ClientError) Error() string {
	if e.Err != nil {
		return e.PublicMsg + ": " + e.Err.Error()
	}
	return e.PublicMsg
}

func (e *ClientError) Unwrap() error {
	return e.Err
}

func PublicMessage(err error) (string, bool) {
	var ce *ClientError
	if errors.As(err, &ce) {
		return ce.PublicMsg, true
	}
	return "", false
}

func IsAuthFailed(err error) bool {
	var ce *ClientError
	return errors.As(err, &ce) && ce.AuthFailed
}

type RunResult struct {
	Stdout    string
	Stderr    string
	ExitCode  int
	Truncated bool
	Bytes     int
}

type Runner interface {
	Run(ctx context.Context, host config.HostConfig, cmd string, maxBytes int64) (RunResult, error)
}

type Session interface {
	Run(ctx context.Context, cmd string, maxBytes int64) (RunResult, error)
	Close() error
}

type SessionOpener interface {
	OpenSession(ctx context.Context, host config.HostConfig) (Session, error)
}

type Dispatcher struct {
	Native *NativeRunner
	SysSSH *SysSSHRunner
}

func NewDispatcher(connectTimeout time.Duration, vaultStore vault.Store) *Dispatcher {
	return &Dispatcher{
		Native: &NativeRunner{ConnectTimeout: connectTimeout, Vault: vaultStore},
		SysSSH: &SysSSHRunner{ConnectTimeout: connectTimeout},
	}
}

func (d *Dispatcher) Run(ctx context.Context, host config.HostConfig, cmd string, maxBytes int64) (RunResult, error) {
	if host.UseSystemSSH {
		return d.SysSSH.Run(ctx, host, cmd, maxBytes)
	}
	return d.Native.Run(ctx, host, cmd, maxBytes)
}

func (d *Dispatcher) OpenSession(ctx context.Context, host config.HostConfig) (Session, error) {
	if host.UseSystemSSH {
		return &singleCallSession{runner: d.SysSSH, host: host}, nil
	}
	return d.Native.OpenSession(ctx, host)
}

type singleCallSession struct {
	runner Runner
	host   config.HostConfig
}

func (s *singleCallSession) Run(ctx context.Context, cmd string, maxBytes int64) (RunResult, error) {
	return s.runner.Run(ctx, s.host, cmd, maxBytes)
}

func (s *singleCallSession) Close() error {
	return nil
}

// readLimited reads up to maxBytes+1 bytes from r to detect truncation without
// buffering unbounded output in memory.
func readLimited(r io.Reader, maxBytes int64) (content string, truncated bool, err error) {
	if maxBytes <= 0 {
		return "", false, nil
	}
	limit := maxBytes
	if maxBytes < math.MaxInt64 {
		limit = maxBytes + 1
	}
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if maxBytes < math.MaxInt64 && int64(len(data)) > maxBytes {
		return string(data[:maxBytes]), true, err
	}
	return string(data), false, err
}

// readLimitedAndDrain reads up to maxBytes bytes and discards any remaining data
// so noisy stderr never blocks Wait() on a full pipe buffer.
func readLimitedAndDrain(r io.Reader, maxBytes int64) string {
	data, _ := io.ReadAll(io.LimitReader(r, maxBytes))
	_, _ = io.Copy(io.Discard, r)
	return string(data)
}
