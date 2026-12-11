//go:build !windows

package stepup

import "syscall"

const openNoFollowFlag = syscall.O_NOFOLLOW
