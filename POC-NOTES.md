# Proof of concept: the phone's internet for every app (Relay-style) and Android → Android

**Status: proof of concept, not for merge.** This branch shows that a Relay-style full tunnel fits into
TwinDesk with little glue. It is meant as a starting point. It works in a first manual test, but it has
not been tested systematically. Known gaps are listed below.

Related: #361 (the phone's internet on the computer), #277 (Internet over USB).

## What it adds

| Part | Where | What it does |
|---|---|---|
| Android → Android, proxy | `PeerNet.kt`, `PhoneNet.kt`, `Peer.kt`, `PeerUi.kt` | Over *Connect with Android*, "Use {name}'s internet": a local HTTP/SOCKS proxy on the receiving phone dials the other phone's existing PhoneNet relay (TDN1). A VpnService with no routes only sets `setHttpProxy`, so nothing is configured by hand. |
| Computer, full tunnel | `PhoneTun.kt`, `shared/phonetun.js`, `shared/ui-adb.js` | *Phone's internet › How: All apps (tunnel)*. The phone runs Relay's WireGuard endpoint (wireguard-go + gVisor netstack). Windows runs Relay's `relaywg-client` (WinTun) with one UAC prompt. TCP and UDP from every app, including apps that ignore the proxy. Keys are fresh each time and travel only over the TwinDesk session, so there is no separate pairing. |
| Android → Android, full tunnel | `PeerTun.kt`, `native/relaywg/tdclient_*.go` | The receiving phone runs a WireGuard client on a VpnService TUN. This uses a small client added to the same Go module, so there is only one Go runtime in the app. One phone endpoint serves the computer (10.13.37.2) and a phone (10.13.37.3). |

Options in the card (All apps): *Block traffic around the tunnel* (on), *Kill switch* (off), and *Keep
local network outside the tunnel* (off, so subnets the phone's VPN routes still work). The switch never
starts by itself on app start or reconnect.

## Relay code

`native/relaywg/` is Relay's `wg/` (GPL-3.0, Mahdi Mortazavi, commit `e43126fc`), credited in
`THIRD_PARTY_NOTICES`. TwinDesk changes to it:
- `tdclient_*.go`: the Android client.
- `-guid` on `cmd/relaywg-client`: one adapter, so Windows keeps one network instead of "TwinDesk 2, 3, …".
- `tunhost/TunHost.cs`: a small host. It owns the config pipe (DACL: Administrators and SYSTEM, client
  PID checked) and hash-checks the client and `wintun.dll` before elevating.

## Build

- Go ≥ 1.25, gomobile/gobind at the `golang.org/x/mobile` version pinned in `native/relaywg/go.mod`, Android NDK r27 (`27.0.12077973`).
- `native/relaywg/build-aar.ps1` → `android/app/libs/relaywg.aar`. This adds about 10 MB per ABI to the APK.
- `native/relaywg/build-client.ps1` builds `relaywg-client.exe` and fetches `wintun.dll` (hash-checked).
- `native/relaywg/build-tunhost.ps1` builds `twindesk-tunhost.exe` and writes `hashes.json`.
- Unrelated build notes: `windows-helper/shellmenu/build.cmd` needs `user32.lib` (set `LINK=user32.lib`). `npm run dist:portable` fails from Git Bash with a tar error and works from PowerShell.

Without the AAR, the phone advertises no tunnel capability. Without the Windows files, the *All apps*
choice is hidden.

## Tested

- Unit tests: Android `testFullDebugUnitTest`, plus `shared/test/phonetun.test.js` and `phonenet.test.js`.
- Manual: computer full tunnel with one phone. Traffic left through the phone's network.
- Not yet: Android → Android, kill switch, roaming, multiple phones, Android 14+ foreground-service behaviour on more devices, macOS/Linux (the computer side is Windows only; others keep the proxy).

## Known gaps (before this could be merged)

1. **One session at a time:** a second control session to the sharing phone ends the first, so the computer and a phone are not yet served together in practice.
2. **Proxy authentication is one-sided:** the PeerNet proxy proves the requester to the provider, but the receiver does not verify the provider's identity on the data channel. It should be bound to the paired TLS identity.
3. **Unbounded threads:** the proxies start threads before authentication, and concurrent handshakes have no limit.
4. **The VPN label can be wrong:** "Through the phone's VPN" may be inaccurate if the phone's VPN excludes TwinDesk. The DNS fallback can go to a public resolver.
5. **No single VPN owner:** proxy, full tunnel and USB tether VpnServices are not managed by one owner on Android.
6. **Portable can be tampered with:** another program running as the same user could swap the files before TwinDesk starts. An installed, admin-owned location would close this.
7. **Phone IP changes:** if the phone changes IP while blocking is on, the session to it is blocked, because the bypass is fixed at start.
