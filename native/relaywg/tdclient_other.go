//go:build !linux

// TwinDesk addition (not from Relay), GPL-3.0: tdclient_linux.go's client is Android's (a
// VpnService TUN); elsewhere these say so.

package relaywg

import "errors"

func StartClient(fd int, ipcConfig string) error {
	return errors.New("relaywg: the client runs on Android only")
}

func StopClient() {}

func ClientStats() string { return "0 0 0" }
