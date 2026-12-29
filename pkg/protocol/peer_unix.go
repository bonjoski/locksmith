//go:build darwin || linux

package protocol

import (
	"net"

	kituds "github.com/bonjoski/kit/uds"
)

func getSocketPeerCred(conn net.Conn) (pid int, uid uint32, gid uint32, err error) {
	cred, err := kituds.GetPeerCred(conn)
	if err != nil {
		return 0, 0, 0, err
	}
	if err := kituds.RequireSameUID(cred); err != nil {
		return 0, 0, 0, err
	}
	return cred.PID, cred.UID, cred.GID, nil
}
