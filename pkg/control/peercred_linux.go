//go:build linux

package control

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

type peerCred struct {
	PID int32
	UID uint32
	GID uint32
}

// getPeerCred reads kernel-verified peer credentials from a Unix domain socket
// using SO_PEERCRED.
func getPeerCred(conn net.Conn) (peerCred, error) {
	uconn, ok := conn.(*net.UnixConn)
	if !ok {
		return peerCred{}, fmt.Errorf("expected unix socket connection, got %T", conn)
	}
	raw, err := uconn.SyscallConn()
	if err != nil {
		return peerCred{}, fmt.Errorf("syscall conn: %w", err)
	}
	var cred *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return peerCred{}, fmt.Errorf("raw control: %w", err)
	}
	if sockErr != nil {
		return peerCred{}, fmt.Errorf("SO_PEERCRED: %w", sockErr)
	}
	return peerCred{
		PID: cred.Pid,
		UID: cred.Uid,
		GID: cred.Gid,
	}, nil
}
