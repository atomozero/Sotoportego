/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef TAILSCALE_BACKEND_H
#define TAILSCALE_BACKEND_H


#include <Locker.h>
#include <OS.h>
#include <String.h>

#include <vector>

#include "CarrierRoutes.h"
#include "VPNBackend.h"
#include "VPNStats.h"

#include "MagicSock.h"
#include "TSDerp.h"
#include "TSIdentity.h"
#include "TSRoutes.h"
#include "TSSessionState.h"

class BMessageRunner;

namespace ts { class ControlSession; }


// Tailscale backend -- full, in-process Tailscale ("level C"), built from
// scratch the same way WireGuardBackend was (Haiku has no packaged tailscaled).
//
// This is the Phase 0 scaffold: it satisfies the VPNBackend seam so the daemon
// can construct and select it, but Connect() only reports that the backend is
// not implemented yet. The real machinery -- the ts2021 control channel, the
// network-map long poll, magicsock (STUN + disco + direct paths), the DERP
// relay client and MagicDNS -- lands phase by phase per design/tailscale/.
//
// The data plane reuses the existing WireGuard transport (WireGuardCrypto +
// the WGPeer unit factored out in Phase 3); what is new here is everything that
// decides who the peers are and how packets reach them. See
// design/tailscale/DESIGN.md for the architecture and ROADMAP.md for the plan.
//
// Threading, once implemented, mirrors the other backends: all state mutation
// happens on the daemon looper, and worker threads (control, magicsock reader,
// DERP reader, tun reader) post results back via BMessenger(this).
class TailscaleBackend : public VPNBackend {
public:
								TailscaleBackend();
	virtual						~TailscaleBackend();

	virtual	status_t			Connect(const VPNProfile& profile);
	virtual	status_t			Disconnect();
	virtual	VPNState			State() const;
	virtual	VPNStats			Stats() const;
	virtual	const char*			BackendName() const;
	virtual	BString				LocalIP() const;
	virtual	bool				CarriesAll() const;
	virtual	BString				Carrier() const;
	virtual	BString				RemoteIP() const;
	virtual	void				FillPeers(BMessage& out);
	virtual	status_t			SetExitNode(const BString& id);

	virtual	void				MessageReceived(BMessage* message);

	virtual	void				RecoverIfCrashed();

private:
			void				_SetState(VPNState state,
									const char* detail = NULL);

	// Control worker: runs the ts2021 handshake + registration off the looper,
	// posting AuthURL / authorized / failed back via BMessenger(this). It never
	// mutates backend state directly.
			void				_StartWorker();
	static	int32				_WorkerEntry(void* self);
			int32				_RunControlFlow();
	// After authorization, long-poll the network map on the session's HTTP/2
	// connection, applying each MapResponse to fSession and posting netmap
	// summaries back to the looper. Returns when stopped or the stream ends.
			void				_RunMap(ts::ControlSession& session,
										BMessenger& self);
			// Drive one map long-poll to its end (establish, stream, apply). Sets
			// *outEstablished once the request is accepted; returns the reason the
			// session ended. Posts no terminal failure -- the reconnect loop in
			// _RunMap owns teardown. This is the unit the auto-reconnect wraps.
			status_t			_RunMapSession(ts::ControlSession& session,
										BMessenger& self, bool* outEstablished);
			// Sleep up to `usec`, returning false early if a stop was requested,
			// so a Disconnect during a reconnect backoff is honoured promptly.
			bool				_SleepInterruptible(bigtime_t usec);
			void				_StopWorker();

	// Bring up a tun/N slot and assign our tailnet IPv4 (/10 CGNAT) to it, once
	// the first netmap gives us a self address; _TeardownTun removes it.
			void				_BringUpTun(const char* selfIPv4);
			void				_TeardownTun();
	// Install/remove system routes for peer subnet-router CIDRs so the kernel
	// delivers those packets to the tun (where the peer-set demux forwards them
	// to the right peer). Reconciled against the netmap on each update; the exit
	// node default route is not auto-installed. Torn down on stop.
			void				_SyncRoutes();
			void				_TeardownRoutes();
	// Exit node: route all traffic through a chosen peer that advertises
	// 0.0.0.0/0. Reconciled from the tun reader's tick against the requested
	// selection; the underlay carve-outs (control, DERP, the exit node's own
	// endpoints) are kept pinned to the carrier and re-pinned as the path shifts
	// from relay to direct, so our own packets never loop into the tunnel.
			void				_SyncExitNode();
			void				_WatchExitRoutes();
			void				_EnableExitNode(const char* nodeKeyHex);
			void				_DisableExitNode();
			void				_ReconcileExitCarveouts();
			void				_ExitUnderlayIPs(const char* nodeKeyHex,
									std::vector<BString>& out);
	// Open the magicsock UDP socket and learn our public endpoint via a DERP
	// STUN server from the netmap. Runs on the worker thread (STUN blocks).
			void				_BringUpMagicSock(BMessenger& self);

	// The packet data plane: two reader threads move IP packets between the tun
	// device and the peers over magicsock (WireGuard type-4), lazily running a
	// per-peer handshake on first traffic and choosing the send path. Access to
	// the peer set is guarded by fSessionLock (the map worker mutates it).
			void				_StartDataPlane();
			void				_StopDataPlane();
	static	int32				_TunReaderEntry(void* self);
	static	int32				_SockReaderEntry(void* self);
	static	int32				_DerpReaderEntry(void* self);
			int32				_RunTunReader();
			int32				_RunSockReader();
			int32				_RunDerpReader();
	// Connect the DERP relay for the netmap's home region (a fallback path when
	// no direct route exists). Runs on the worker.
			void				_BringUpDerp();
	// DERP resilience (all guarded by fDerpLock): mark the relay down and free
	// its TLS session after a drop; reconnect to the same home region; and send a
	// periodic client keepalive so an idle relay flow isn't reaped by a firewall.
			void				_DerpMarkDown();
			bool				_DerpReconnect();
			void				_DerpKeepaliveTick(bigtime_t now);
	// Tell control our home DERP region (endpoint "127.3.3.40:<region>") plus
	// our LAN endpoint, via a one-shot MapRequest on a second connection, so
	// peers get a return path to us over the relay. Runs on the worker after
	// _BringUpDerp.
			void				_AdvertiseDerpHome(const char* lanEndpoint);
	// Demux one raw WireGuard packet (from magicsock or DERP): a handshake
	// response completes the session; a type-4 data message decrypts to the tun.
			void				_HandleWireGuardPacket(const uint8* buf,
									size_t len);
	// Handle an inbound disco packet: answer a ping with a pong; on a pong,
	// upgrade the peer's path to the direct address it arrived from.
			void				_HandleDiscoPacket(const uint8* buf, size_t len,
									const struct sockaddr_in& from);
	// Same, for a disco message from either path: `from` for UDP, or
	// `derpSrc` (the sender's node key) when DERP relayed it; the pong goes
	// back the same way.
			void				_HandleDisco(const uint8* buf, size_t len,
									const struct sockaddr_in* from,
									const uint8* derpSrc);
	// Probe a peer's candidate endpoints with a disco ping (throttled), so a
	// returning pong can upgrade its path off DERP. Caller holds fSessionLock.
			void				_SendDiscoPing(ts::ManagedPeer* peer);

	// MagicDNS: a UDP:53 resolver bound to our tailnet address that answers
	// tailnet names from the netmap and forwards the rest to an upstream.
			void				_StartMagicDns();
			void				_StopMagicDns();
	static	int32				_DnsEntry(void* self);
			int32				_RunDnsServer();
	// Encapsulate + send `packet` to `peer` on its current path (direct UDP for
	// now); lazily initiates a handshake if the peer has no transport keys yet.
	// Caller holds fSessionLock.
			void				_SendToPeer(ts::ManagedPeer* peer,
									const uint8* packet, size_t len);
	// Send raw WireGuard bytes to a peer over its best path (direct or DERP).
			void				_SendPeerBytes(ts::ManagedPeer* peer,
									const uint8* buf, size_t len);
			// Periodic per-peer upkeep run off the tun reader's tick: rekey a live
			// session before it ages out (make-before-break), expire a dead one,
			// and send a persistent keepalive on an idle session. This is what
			// keeps a connection alive past the WireGuard REJECT_AFTER_TIME that
			// otherwise dropped it after a few minutes.
			void				_MaintainPeers();

			VPNState			fState;
			VPNStats			fStats;
			BString				fLocalIP;	// our 100.x tailnet address
			BString				fRemoteIP;	// control/DERP endpoint summary

			// Persistent machine/node/disco keypairs, loaded-or-created on the
			// first Connect and reused across the session (and across restarts,
			// via the keystore). See TSIdentity.
			ts::TSIdentity		fIdentity;

			// Connect() snapshots what the worker needs so the thread never
			// touches the (caller-owned) VPNProfile.
			BString				fControlHost;
			BString				fHostname;
			BString				fAuthKey;

			thread_id			fWorker;		// -1 when none
			volatile bool		fStopRequested;	// set from another thread

			// The netmap-derived data-plane state, updated by the map loop.
			ts::SessionState	fSession;

			// Haiku tun slot once brought up: "tun/N", "/dev/tun/N" and the
			// tailnet self address assigned to it (the on-link next hop for
			// subnet routes).
			BString				fTunInterface;
			BString				fTunNode;
			BString				fTunSelfIP;

			// System subnet routes we've installed onto the tun (peer subnet
			// routers), reconciled against the netmap; removed on teardown.
			std::vector<ts::SubnetRoute>	fInstalledRoutes;

			// Exit node selection + applied full-tunnel state. fDesiredExitNode
			// (guarded by fSessionLock) is what the user asked for; the rest is
			// touched only by the tun reader thread that applies it.
			BString				fDesiredExitNode;	// node key hex, "" = none
			BString				fActiveExitNode;	// currently applied
			std::vector<BString>	fExitCarveouts;	// /32s pinned to the carrier
			// Addresses of the control server and of the relay fExitDerpHost.
			std::vector<BString>	fExitHostIPs;
			BString				fExitDerpHost;
			BString				fExitOrigGateway;	// carrier default we replaced
			BString				fExitOrigGatewayIface;
			bool				fExitDefaultReplaced;
			CarrierRoutes		fCarrierRoutes;

			// The magicsock UDP socket (worker-owned) and our discovered public
			// endpoint.
			ts::MagicSock		fMagicSock;

			// Data-plane: the tun fd and the two reader threads, plus a lock
			// guarding fSession against the concurrent map worker.
			int					fTunFd;			// /dev/tun/N, -1 when none
			thread_id			fTunReader;		// -1 when none
			thread_id			fSockReader;	// -1 when none
			thread_id			fDerpReader;	// -1 when none
			int					fDnsFd;			// MagicDNS UDP:53, -1 when none
			thread_id			fDnsThread;		// -1 when none
	mutable	BLocker				fSessionLock;

			// DERP relay for the home region (fallback path). fDerpLock guards the
			// connection's up/down transitions (reconnect Close+Connect) against
			// the senders on other threads; fDerpUp is the flag they consult.
			ts::DerpClient		fDerp;
			BLocker				fDerpLock;
			bool				fDerpUp;
			int					fDerpHomeRegion;	// -1 until connected
			BString				fDerpHost;			// home region host, for reconnect
			bigtime_t			fLastDerpKeepalive;	// last client keepalive sent

			// Set by the worker once the identity is loaded from the keystore,
			// which may wait on Haiku's keyring-access prompt; the one-shot
			// runner tells the user if that takes a while.
			volatile bool		fIdentityReady;
			BMessageRunner*		fKeyringSlowRunner;
};


#endif	// TAILSCALE_BACKEND_H
