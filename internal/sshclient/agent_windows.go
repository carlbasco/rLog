//go:build windows

package sshclient

import (
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

const windowsAgentPipe = `\\.\pipe\openssh-ssh-agent`

func dialAgent(timeout time.Duration) (net.Conn, error) {
	return winio.DialPipe(windowsAgentPipe, &timeout)
}
