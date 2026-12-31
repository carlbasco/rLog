package sshclient

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"rlog/internal/config"
)

type SysSSHRunner struct {
	ConnectTimeout time.Duration
}

func (s *SysSSHRunner) Run(ctx context.Context, host config.HostConfig, cmd string, maxBytes int64) (RunResult, error) {
	timeout := s.ConnectTimeout
	if timeout <= 0 {
		timeout = config.DefaultConnectTimeout
	}
	connectSecs := int(math.Ceil(timeout.Seconds()))
	if connectSecs < 1 {
		connectSecs = 1
	}

	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()

	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ClearAllForwardings=yes",
		"-o", "ForwardAgent=no",
		"-o", "PermitLocalCommand=no",
		"-o", "LogLevel=ERROR",
		"-o", fmt.Sprintf("ConnectTimeout=%d", connectSecs),
		"-T",
	}
	if host.User != "" {
		args = append(args, "-l", host.User)
	}
	args = append(args, "--", host.SSHAlias, cmd)
	// #nosec G204 -- invokes system ssh with fixed hardening flags, "--", validated alias, and quoted read-only command.
	ec := exec.CommandContext(cmdCtx, "ssh", args...)

	stdoutPipe, err := ec.StdoutPipe()
	if err != nil {
		return RunResult{}, &ClientError{PublicMsg: "SSH stdout pipe failed", Err: err}
	}
	stderrPipe, err := ec.StderrPipe()
	if err != nil {
		return RunResult{}, &ClientError{PublicMsg: "SSH stderr pipe failed", Err: err}
	}

	if err := ec.Start(); err != nil {
		return RunResult{}, &ClientError{PublicMsg: "failed to start local ssh client", Err: err}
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
			cmdCancel()
		}
	}()
	go func() {
		defer wg.Done()
		stderrStr = readStderrHeadTail(stderrPipe, 4096, 4096)
	}()

	wg.Wait()
	waitErr := ec.Wait()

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
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if exitErr.ExitCode() == 255 {
				return RunResult{}, &ClientError{PublicMsg: "SSH connection failed", Err: exitErr}
			}
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, &ClientError{PublicMsg: "SSH command failed", Err: waitErr}
	}
	return res, nil
}
