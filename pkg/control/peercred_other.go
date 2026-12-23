//go:build !linux

package control

import (
	"errors"
	"net"
)

type peerCred struct {
	PID int32
	UID uint32
	GID uint32
}

func getPeerCred(conn net.Conn) (peerCred, error) {
	return peerCred{}, errors.New("SO_PEERCRED is only supported on Linux")
}
