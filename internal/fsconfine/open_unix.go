//go:build !windows

package fsconfine

import "syscall"

const nonBlockOpenFlag = syscall.O_NONBLOCK
