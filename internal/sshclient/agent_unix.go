//go:build !windows

package sshclient

import (
	"net"
	"os"
	"time"
)

func DialAgent(timeout time.Duration) (net.Conn, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, os.ErrNotExist
	}
	// #nosec G704 -- dialing the local user's SSH_AUTH_SOCK Unix socket for ssh-agent authentication.
	return net.DialTimeout("unix", sock, timeout)
}

func dialAgent(timeout time.Duration) (net.Conn, error) {
	return DialAgent(timeout)
}
