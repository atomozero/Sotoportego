# Sotoportego

Native VPN client for Haiku. A privilege-separated background daemon owns the
VPN lifecycle; a Haiku-native GUI and a CLI drive it over `BMessage`. Three
backends plug into one seam:

* **OpenVPN** — end to end: `.ovpn` import, openvpn management-interface
  session, `tun/N` set-up and routing fix-up.
* **WireGuard** — from scratch, in-process (Haiku has no `wg`): the Noise
  IKpsk2 handshake, ChaCha20-Poly1305 transport, rekey, an RFC 6479
  anti-replay window and `AllowedIPs` routing, split or full tunnel.
* **Tailscale** *(experimental)* — from scratch, in-process (Haiku has no
  `tailscaled`): the `ts2021` control plane, streamed network map, a WireGuard
  data plane with rekey, DERP relay, disco NAT traversal, MagicDNS, subnet
  routes, exit nodes and a live tailnet map.

<p align="center">
  <img src="img/screenshot01.png" alt="The Connections tab" width="720" /><br/>
  <em>The banner tells whether the traffic really goes through the VPN.</em>
</p>
<p align="center">
  <img src="img/screenshot02.png" alt="The Servers tab" width="355" />
  <img src="img/screenshot03.png" alt="The Statistics tab" width="355" />
</p>

If Sotoportego saves you time, consider supporting development:
[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-atomozero-yellow?logo=buymeacoffee)](https://buymeacoffee.com/atomozero)
· [Community forum](https://forum.desktoponfire.com/d/17-sotoportego-a-native-vpn-client-for-haiku/)


## Features

* **Privilege-separated design** — a background daemon (`B_BACKGROUND_APP`,
  hidden from Deskbar) owns the VPN lifecycle; the GUI and CLI are user-facing
  clients that talk to it over `BMessage`. Native Haiku IPC all the way down
  (`BApplication` / `BLooper` / `BHandler`) — no sockets, no JSON.
* **Says what is really protected** — once a second the daemon compares the
  routing table and the DNS servers with what the connection wants. The banner,
  the Deskbar icon and `sotoportego_cli status` then say *Protected* (all of
  it), *Partly protected* (names are looked up outside, or programs that were
  already open may do so), *Some networks only*,
  *Not protected* (the connection dropped and traffic leaves) or *Traffic
  stopped*.
* **Pluggable backends** (`VPNBackend`) — OpenVPN, WireGuard and Tailscale plug
  into the same seam; the daemon picks one per profile.
* **OpenVPN** — spawns `openvpn` with a management socket, parses its events on
  a reader thread, brings up `tun/N` and installs the pushed routes itself
  (Haiku's openvpn hardcodes the physical interface, so routing is ours). Both
  split and full tunnels; DNS applied on a full tunnel and restored on
  disconnect.
* **WireGuard** — a from-scratch in-process backend, validated end to end on
  Haiku against a real server. Import a `.conf` like an `.ovpn`.
* **Tailscale** *(experimental)* — see [Tailscale](#tailscale-experimental) below.
* **VPN Gate servers** — a pan/zoom world map of the public VPN Gate
  catalogue, with a table of the servers next to it; *Save* adds one to your
  connections.
* **Connections you can edit** — name, user name, what goes through the VPN,
  whose DNS servers to use, and whether to connect again after a drop.
* **Credentials with optional remember** — asked before connecting; the
  password is kept in the Haiku keystore (`BKeyStore`) only if you say so.
* **Statistics** — speed, traffic, and a log of what happened, in plain words.
  *Copy for a report* leaves out addresses, names and positions.
* **Auto-reconnect with backoff**, **desktop notifications** and a **Deskbar
  icon** in the colour of the state.
* **Connect at launch** — chosen above the list of connections. With
  *Connections ▸ Start Sotoportego at login* the VPN comes up at every login.
* **English and Italian**. To add a language, translate
  `src/gui/locales/en.catkeys`.
* **CLI** — `sotoportego_cli` drives the daemon headlessly (see
  [CLI](#cli)).
* **Keyboard shortcuts + scripting** — Command-key shortcuts for the common
  actions, and a scripting suite so the app can be driven with Haiku's `hey`
  (`hey Sotoportego do Connect` / `do Disconnect`).


## Requirements

* **Haiku R1/beta5 or newer** on x86_64, with the standard `makefile-engine`.
* **OpenVPN** (for OpenVPN profiles): `pkgman install openvpn`.
* **libcrypto** (OpenSSL 3, ships with Haiku) — for WireGuard and Tailscale.
* The kernel **tunnel** add-on, shipped with Haiku. The daemon brings up
  `tun/N` with `ifconfig` on every Connect, so no manual setup is required.


## Build

```
make                       # daemon + CLI + GUI
make clean                 # remove build artifacts
```

Binaries land in each subdirectory's `objects.x86_64-cc13-release/`. To bundle
a Haiku package, run `./scripts/make-hpkg.sh` — it builds everything and writes
`dist/sotoportego-<version>-x86_64.hpkg`. Install with
`pkgman install dist/sotoportego-*.hpkg`, or drop the `.hpkg` into
`~/config/packages/`.

Building on **32-bit Haiku (x86)**? See
[BUILD-32bit.md](BUILD-32bit.md) — same steps, run under `setarch x86`.


## Run

Launch the GUI (`./src/gui/objects.x86_64-cc13-release/Sotoportego`); it starts
the daemon automatically via `be_roster`.

### OpenVPN / ProtonVPN

1. **Add… ▸ From a file** imports one or more `.ovpn` files, or drop them on
   the window (ProtonVPN and most providers let you download standard OpenVPN
   configs — no separate account to wire in). The daemon keeps its own copy, so
   you can delete the originals.
2. Select a connection; the lines below the list say what it will do.
3. **Connect**, enter the credentials (tick **Remember the password** to skip the
   prompt next time — for ProtonVPN use the *OpenVPN/IKEv2* credentials from
   the dashboard, not your Proton login).
4. **Disconnect** removes the routes and `tun/N` we created, leaving the
   routing table as it was found.

A new connection sends through the VPN what its file and its server ask for:
everything, or only some networks. **Edit…** can send everything instead, which
is also what connections imported before version 0.5 do.

### WireGuard

Import a `.conf` the same way as an `.ovpn` and Connect. A full tunnel
(`0.0.0.0/0`, or its two halves `0.0.0.0/1, 128.0.0.0/1`) takes over the
default route and applies the config's DNS. IPv6 `AllowedIPs` are logged and
skipped — Haiku's tun driver has no `AF_INET6`.

### What a full tunnel covers

While a full tunnel is up — OpenVPN, WireGuard or a Tailscale exit node —
Sotoportego takes the default routes of all the network connections out of the
routing table, the IPv6 ones too, and looks four times a second whether DHCP
or a router put one back. They return when you disconnect, or when the daemon
starts again after a crash. IPv6 sites are therefore not reachable during the
connection. If the traffic can't be kept in the tunnel, the connection ends
with an error.

Names are looked up at the DNS servers of the VPN, through the tunnel: the
ones in the WireGuard config, or the ones the OpenVPN server sends or the
profile names (`dhcp-option DNS`). Your own `resolv.conf` is kept next to it as
`resolv.conf.sotoportego` and comes back at the end.

**Programs that were already open** before you connected may go on asking the
DNS servers they found when they started, outside the VPN if those are in the
local network: Haiku reads `resolv.conf` once per program. Close and reopen
them, the browser first of all.

What is not covered:

* The local network stays reachable directly. When the VPN names no DNS server,
  and with a Tailscale exit node, your own DNS servers stay in use: if they are
  in the local network, they see the names you look up. Sotoportego doesn't
  pick a server for you; for OpenVPN and WireGuard it says so when it connects.
* A route that comes back stays for a moment, up to a second.
* There is no kill switch. While OpenVPN reconnects by itself the default
  routes stay out of the table, but when a connection ends and Sotoportego
  starts a new one, traffic leaves the normal way in between.

### Tailscale *(experimental)*

Tailscale is a mesh VPN: every device joins a *tailnet* and reaches the others
directly (or via a relay). Sotoportego implements the client from scratch.

1. **Create an account** (if needed): *Tailscale → Create a Tailscale
   account…* — Tailscale signs you in with an identity provider, not
   email/password.
2. **Add the network**: *Tailscale → Add a Tailscale network…*, name it, leave
   the control server as `controlplane.tailscale.com` (or a self-hosted
   Headscale), and leave **Auth key** blank for browser sign-in.
3. **Connect**: a browser opens to authorize the machine (skipped if already
   authorized or you pasted a pre-auth key). The node's `100.x`
   address is below the list.
4. **See the tailnet**: *Tailscale → Peers and exit node…* for the list, or *Tailscale →
   Map of the network…* for a live graph — this device at the centre, peers on a ring,
   edges coloured by path (direct/relay) with traffic animated along them.
   Click a peer for its details, and route through an exit-capable peer with
   the panel's **Use as exit node** button.

The control plane, network map, routing, subnet routes, MagicDNS, DERP relay
and WireGuard data plane (with initiator + responder rekey) are implemented and
were confirmed live end to end, including direct NAT traversal. It's marked
*experimental* while exit-node full-tunnel routing and long-run stability are
hardened. A pre-auth key (for headless machines) is stored in the Haiku
keystore, never in the profile. See `design/tailscale/`; the offline test suite
is `make -C src/backend/tailscale/tests check`.

### Public servers

The **Servers** tab shows the public VPN Gate catalogue on a world map. Choose a
country, or click a pin, and pick a server in the table: **Connect to this one**
adds it to your connections and connects, **Save** only adds it.

These servers are run by volunteers, who can see the traffic that isn't
encrypted and usually keep logs for two weeks.

### Who gets to know what

* The list of servers comes from `vpngate.net` when the Servers tab is opened,
  and the images of the map from `tile.openstreetmap.org` (*View ▸ Map images on
  or off*). Both see your IP address.
* Your external IP and position are asked from `ip-api.com` only if you say so.
  Sotoportego asks the first time the Servers tab is opened; the choice is in
  *View ▸ Show my external IP and position*.

### CLI

`sotoportego_cli` drives the same daemon headlessly, connecting a profile **by
name** so scripts target an exact profile:

```
sotoportego_cli list                    # saved profiles
sotoportego_cli connect Haiku-my-tailnet
sotoportego_cli status | peers          # session status / tailnet peers
sotoportego_cli exit-node <peer|off>    # route via a Tailscale exit node
sotoportego_cli disconnect
sotoportego_cli watch [seconds]         # print status changes for a while
```


## Verify the tunnel

`scripts/verify-tunnel.sh`, run from another terminal while **Connected**,
asserts in order that a `tun/N` exists, the default route is on it, there is no
other default route (IPv4 or IPv6), and an external-IP check reports a different address than the local wifi IP — the only
step that proves outbound traffic is actually carried by the tunnel. It exits
non-zero on the first failure.


## Layout

```
src/common/    Shared types + wire protocol (VPNProfile, VPNProtocol.h, ...)
src/backend/   VPNBackend seam + OpenVPN, WireGuard and tailscale/ backends
src/server/    The daemon (BApplication/BLooper), profile store, VPNGate fetcher
src/cli/       sotoportego_cli
src/gui/       Sotoportego — GUI (main window, tailnet map, VPNGate map, Deskbar)
scripts/       make-hpkg.sh, cross-build.sh, collect-catkeys.sh, verify-tunnel.sh
```

| Binary               | MIME signature                              |
| -------------------- | ------------------------------------------- |
| `sotoportego_server` | `application/x-vnd.VePro-SotoportegoServer` |
| `sotoportego_cli`    | `application/x-vnd.VePro-SotoportegoCLI`    |
| `Sotoportego`        | `application/x-vnd.VePro-Sotoportego`       |


## Architecture notes

* **The daemon is the single source of truth.** Clients can come and go (close
  the GUI without dropping the session); the daemon keeps the state
  authoritative and hands reconnecting clients the current snapshot plus the
  profile list on `kMsgSubscribe`.
* **State mutations happen on the looper thread** — worker/reader threads post
  parsed events back via `BMessenger`, so `MessageReceived` is the only place
  state changes.
* **`docs/` and `tests/` are intentionally not tracked** — they live on disk
  for the author's workflow; the tracked tree is the shipping artefact.


## Roadmap

* **Tailscale** — shipping as *experimental*. Remaining: validating exit-node
  full-tunnel routing against a live exit node and long-run stability hardening.
* **IPv6 routing** — blocked upstream in Haiku (the `tunnel` driver rejects
  `AF_INET6`), so all backends are IPv4-only until the driver gains IPv6.
* **IPSec.**


## Support

* [Community forum](https://forum.desktoponfire.com/d/17-sotoportego-a-native-vpn-client-for-haiku/)
  — questions, feedback and bug reports.
* Buy me a coffee: [![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-atomozero-yellow?logo=buymeacoffee)](https://buymeacoffee.com/atomozero)

> **Developer's note**: this software may contain traces of peanuts and LLM. It
> has been developed with passion for the Haiku platform.
