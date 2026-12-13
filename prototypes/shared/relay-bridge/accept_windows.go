//go:build windows

package main

import (
	"errors"
	"net"
	"syscall"
)

const (
	wsaEIntr         = syscall.Errno(10004)
	wsaEMFile        = syscall.Errno(10024)
	wsaEWouldBlock   = syscall.Errno(10035)
	wsaEConnAborted  = syscall.Errno(10053)
	wsaEConnReset    = syscall.Errno(10054)
	wsaENoBufs       = syscall.Errno(10055)
	errNotEnoughMem  = syscall.Errno(8)
	errOutOfMemory   = syscall.Errno(14)
	errNoSysResource = syscall.Errno(1450)
)

func isTransientAcceptError(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	if errors.Is(err, wsaEIntr) || errors.Is(err, wsaEMFile) ||
		errors.Is(err, wsaEWouldBlock) || errors.Is(err, wsaEConnAborted) ||
		errors.Is(err, wsaEConnReset) || errors.Is(err, wsaENoBufs) ||
		errors.Is(err, errNotEnoughMem) || errors.Is(err, errOutOfMemory) ||
		errors.Is(err, errNoSysResource) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func transientAcceptErrorsForTest() []error {
	return []error{wsaEMFile, wsaEWouldBlock, wsaEConnAborted, wsaEConnReset, wsaENoBufs, errNoSysResource}
}
