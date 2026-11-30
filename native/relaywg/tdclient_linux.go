// TwinDesk addition (not from Relay), GPL-3.0: the client half, for a phone using another phone's
// endpoint (PeerTun.kt in TwinDesk). The Kotlin side owns the VpnService; it establishes the TUN,
// detaches its file descriptor and hands it here with a wireguard-go IPC configuration. This is
// what wireguard-android's GoBackend does (tun.CreateUnmonitoredTUNFromFD + device), kept in this
// library so the app carries one Go runtime instead of two.
//
// No socket protection is needed: the VpnService leaves TwinDesk itself out of the tunnel
// (addDisallowedApplication), so this device's UDP to the endpoint takes the phone's own network.
//
// One client at a time, independent of the endpoint (a phone can use one and serve another).

package relaywg

import (
	"errors"
	"fmt"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	clientMu sync.Mutex
	client   *device.Device
)

// StartClient runs a WireGuard client on a VpnService TUN. fd is a detached descriptor: it
// belongs to this library from here on, on success and on failure, with exactly one closer:
//   - before the TUN takes it (bad arguments, not a descriptor that can be non-blocking): closed here;
//   - once tun.CreateUnmonitoredTUNFromFD wrapped it in an os.File (it does after SetNonblock, which
//     is done here first, so it can no longer fail before that): that file is its only closer, on a
//     later error too (wireguard-go keeps it unreachable: its finalizer closes it, hurried by a GC),
//     never a raw close here that could hit a reused descriptor; after success, dev.Close().
func StartClient(fd int, ipcConfig string) error {
	clientMu.Lock()
	defer clientMu.Unlock()
	stopClientLocked()
	if fd < 0 {
		return errors.New("relaywg: no TUN descriptor")
	}
	if ipcConfig == "" {
		unix.Close(fd)
		return errors.New("relaywg: empty configuration")
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return fmt.Errorf("relaywg: not a TUN descriptor: %w", err)
	}
	t, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		runtime.GC() // the os.File it made owns fd now: let its finalizer close it soon
		return fmt.Errorf("relaywg: the TUN didn't open: %w", err)
	}
	dev := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "relaywg-client: "))
	if err := dev.IpcSet(ipcConfig); err != nil {
		dev.Close() // closes the TUN, and with it fd
		return fmt.Errorf("relaywg: rejected configuration: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("relaywg: could not bring the tunnel up: %w", err)
	}
	client = dev
	return nil
}

// StopClient closes the client and its TUN. Safe when nothing runs.
func StopClient() {
	clientMu.Lock()
	defer clientMu.Unlock()
	stopClientLocked()
}

func stopClientLocked() {
	if client != nil {
		client.Close()
		client = nil
	}
}

// ClientStats is "rx tx lastHandshakeUnix" of the client's one peer ("0 0 0" when none runs):
// one call for the three numbers the app shows.
func ClientStats() string {
	clientMu.Lock()
	defer clientMu.Unlock()
	if client == nil {
		return "0 0 0"
	}
	s, err := client.IpcGet()
	if err != nil {
		return "0 0 0"
	}
	var rx, tx, hs int64
	for _, p := range parsePeersIpc(s) {
		rx += p.RxBytes
		tx += p.TxBytes
		if p.LastHandshake > hs {
			hs = p.LastHandshake
		}
	}
	return fmt.Sprintf("%d %d %d", rx, tx, hs)
}
