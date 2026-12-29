//go:build !windows

package fsconfine

import "syscall"

const (
	nonBlockOpenFlag = syscall.O_NONBLOCK
	noFollowOpenFlag = syscall.O_NOFOLLOW
)
