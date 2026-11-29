//go:build !linux

package overlay

import "net"

// checkPeer relies on the 0700 runtime directory where SO_PEERCRED is absent.
func checkPeer(net.Conn) error { return nil }
