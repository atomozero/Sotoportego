/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef OPENVPN_BACKEND_H
#define OPENVPN_BACKEND_H


#include <sys/types.h>

#include <Locker.h>
#include <OS.h>
#include <String.h>

#include <vector>

#include "CarrierRoutes.h"
#include "OpenVPNOptions.h"
#include "TunnelDns.h"
#include "OpenVPNManagement.h"
#include "TunDevice.h"
#include "VPNBackend.h"
#include "WireGuardRoutes.h"

class BPath;
class BMessageRunner;


// Real OpenVPN backend.
//
// On Connect() it spawns the `openvpn` binary with `--management 127.0.0.1
// <port> --management-hold --management-query-passwords --config <ovpn>`,
// connects a TCP socket to that management port, and starts a reader thread
// that streams bytes through OpenVPNManagement::Feed(). Every parsed event is
// posted back to the daemon's looper via a private BMessage so all backend
// state mutations happen on the looper thread (no locks).
//
// On Disconnect() it asks openvpn to terminate via `signal SIGTERM` on the
// management socket; the child's exit closes the socket, the reader sees
// EOF, the looper reaps the team and the state machine settles on
// Disconnected.
class OpenVPNBackend : public VPNBackend {
public:
								OpenVPNBackend();
	virtual						~OpenVPNBackend();

	virtual	status_t			Connect(const VPNProfile& profile);
	virtual	status_t			Disconnect();
	virtual	VPNState			State() const;
	virtual	VPNStats			Stats() const;
	virtual	const char*			BackendName() const;
	virtual	BString				LocalIP() const;
	virtual	BString				RemoteIP() const;
	virtual	bool				CarriesAll() const { return fCarriesAll; }
	virtual	BString				Carrier() const;
	virtual	void				SetCredentials(const BString& user,
									const BString& pass);

	virtual	void				MessageReceived(BMessage* message);

	// Called once during daemon startup, before any Connect(). If the
	// previous run left a session file behind (i.e. daemon or openvpn
	// died with the default route still pointing at a dead tun), tear
	// the broken state down so the user has working internet again. Safe
	// to call when no crash happened: it's a no-op without a session file.
			void				RecoverIfCrashed();

private:
	// --- session file for crash recovery -------------------------------
	// Path: $B_USER_SETTINGS_DIRECTORY/Sotoportego/session
	// Written from _EnsureRoutes(); removed from _RemoveRoutes(). The
	// flattened BMessage carries everything _ApplyRestore needs to undo
	// the install, plus the openvpn pid so RecoverIfCrashed() can tell
	// whether the previous run is really dead.
			bool				_WriteSessionFile() const;
			void				_RemoveSessionFile() const;
	static	status_t			_SessionPath(BPath* path);
			void				_ApplyRestore(const BString& tunIface,
									const BString& tunPeer,
									const BString& origGateway,
									const BString& origGatewayIface,
									const BString& serverIP);

	// --- lifecycle -----------------------------------------------------
			bool				_SpawnOpenVPN(const VPNProfile& profile);
		// Management-socket connect, run as a poll on the looper (via
		// fMgmtPoll) rather than a blocking retry loop. This keeps the
		// daemon responsive during the up-to-5s connect window and lets a
		// Disconnect() that arrives mid-connect actually cancel it -- with
		// the old blocking loop the looper could never dispatch it.
			void				_BeginMgmtConnect();
			void				_TryMgmtConnect();
			void				_OnMgmtConnected();
			void				_StopMgmtPoll();
			void				_StartReader();
			void				_StartStderrReader();
			void				_Cleanup(bool wait);
			int32				_RunReaderLoop();
			int32				_RunStderrLoop();
	static	int32				_ReaderEntry(void* self);
	static	int32				_StderrReaderEntry(void* self);

	// Write a random one-shot password to a temp file so openvpn can
	// authenticate clients to its management interface. Returns the
	// final path on success (also stored in fMgmtPasswordFile) or empty
	// on failure. The file is unlinked from _Cleanup().
			bool				_CreateMgmtPasswordFile();
			void				_RemoveMgmtPasswordFile();

	// --- protocol ------------------------------------------------------
			void				_SendCommand(const char* line);
			void				_PostEvent(const OpenVPNEvent& event);
			void				_HandleManagementEvent(
									const OpenVPNEvent& event);

	// Scan a single openvpn log line for the values our route fix needs:
	// ROUTE_GATEWAY (the original gateway + iface) and PUSH_REPLY's
	// route-gateway (the in-tunnel peer).
			void				_ScanLogLine(const std::string& line);

	// Routing fix-up. The Haiku openvpn port hardcodes rgi->iface for
	// every route it adds, so the pushed default route ends up on the
	// wifi interface and packets disappear. We pass --route-noexec and
	// install the right routes ourselves once the tunnel is up.
	//
	// _EnsureRoutes is idempotent and driven by the live routing table: it
	// (re)pins the VPN server to the carrier, removes every carrier default
	// route, and points the default at the current tunnel peer. It runs on
	// the first CONNECTED, on every CONNECTED after a soft restart, and from
	// the route watchdog. Returns true only when the table afterwards shows
	// the default on the tunnel and nowhere else -- CONNECTED is never
	// reported to clients before that, so traffic can't silently bypass the
	// tunnel while the UI says "Connected".
			bool				_EnsureRoutes(const BString& vpnServerIP);
	// What the profile and the server want in the tunnel. Takes the routes
	// of the session away when that changed.
			void				_ChooseRouting();
			void				_RouteEverything();
			void				_RouteNetworks();
			bool				_NetworksRouted(bool* known) const;
	// Looks for the network the server is reached through; false when it is
	// still the given one.
			bool				_CarrierMoved(BString& gateway,
									BString& iface) const;
			void				_ReportRemovedRoute();
			void				_RemoveRoutes();
	// True when the default route is on fTunInterface and no other
	// interface holds one. `known` is set false when the table could not
	// be read at all (then the answer is meaningless).
			bool				_RoutesLookRight(bool* known = NULL) const;
	// Keeps openvpn's own packets out of the tunnel: routes the VPN server
	// through a network that is connected. Cheap when that is already so.
			void				_PinServer(const BString& serverIP);
			bool				_ServerPinned() const;
	// Sends the name lookups to the DNS servers of the VPN.
			void				_ApplyDns();
			void				_RemoveDnsRoutes();

	// CONNECTED arrived but the routes could not be put in place yet (most
	// often: the PUSH_REPLY log line with the tunnel peer has not been read
	// off the stderr pipe yet). Retry on a short timer before reporting
	// CONNECTED; give up with ERROR after a few seconds.
			bool				_ConfigureTunAddress();
			void				_StartRouteRetry(const BString& vpnServerIP,
									const char* detail);
			void				_StopRouteRetry();
			void				_HandleRouteRetry();
			void				_ReportConnected();
	// Re-check the routing table all the time and repair it if the tunnel no
	// longer owns the default route. Also while openvpn reconnects by itself:
	// the routes stay, and nothing leaves until the tunnel is back.
			void				_StartRouteWatch();
			void				_StopRouteWatch();
			void				_HandleRouteWatch();

			void				_SetState(VPNState state,
									const char* detail = NULL);

			VPNState			fState;
			VPNStats			fStats;
			VPNProfile			fProfile;
			BString				fLocalIP;
			BString				fRemoteIP;
			BString				fAuthUsername;
			BString				fAuthPassword;
		// Guards fAuthUsername/fAuthPassword. Written by SetCredentials() and
		// _Cleanup() on the looper; read by the reader thread when it answers
		// a >PASSWORD prompt.
			BLocker				fCredentialsLock;
	// Values harvested from openvpn's log stream and used by _EnsureRoutes.
	// `fOrigGatewayIface` is the path the kernel's route command wants
	// (e.g. "/dev/net/iprowifi4965/0"); `fTunPeer` is the in-tunnel peer
	// IP that the pushed default route should target.
	// All three are written from the stderr-reader thread (via
	// _ScanLogLine) and read from the looper thread on CONNECTED, so they
	// live behind fScanLock to keep the two in sync.
			BLocker				fScanLock;
			BString				fOrigGateway;
			BString				fOrigGatewayIface;
			BString				fTunPeer;
			BString				fInstalledServerIP;
	// The tunnel peer the currently-installed default route points at.
	// Distinct from fTunPeer, which always reflects the latest
	// PUSH_REPLY: when openvpn soft-restarts the server hands out a new
	// peer, fTunPeer updates immediately but the kernel route still
	// targets the old one until _EnsureRoutes swaps them.
			BString				fInstalledTunPeer;
			bool				fRoutesInstalled;
	// Which Haiku tunnel slot we ended up using this session: e.g. "tun/0"
	// for the interface name (passed to ifconfig and route) and "/dev/tun/0"
	// for the device node (passed to openvpn via --dev-node). Picked at
	// Connect() time by scanning for the first free slot, since previous
	// tun/N instances can land in a stuck state that ifconfig refuses to
	// re-add until reboot.
			BString				fTunInterface;
			BString				fTunNode;
			OpenVPNManagement	fManagement;

	// Live process / connection. Owned by Connect()/_Cleanup().
			pid_t				fPid;			// openvpn pid, -1 when none
			int					fSocket;		// management TCP fd, -1 when none
		// Serializes writes to fSocket. _SendCommand runs from both the looper
		// (Disconnect, _OnMgmtConnected) and the reader thread (answering
		// >PASSWORD/>HOLD); two interleaved sends would corrupt a line-oriented
		// management command.
			BLocker				fSendLock;
			int					fStderrFd;		// child stderr read end, -1 when none
			int					fMgmtPort;		// chosen at spawn time
			thread_id			fReader;		// -1 when no thread alive
			thread_id			fStderrReader;	// -1 when no thread alive
			bool				fStopRequested;	// true after Disconnect()
		// Looper-driven poll for openvpn's management socket during the
		// connecting phase. fMgmtPoll is NULL outside that phase; fMgmtAttempt
		// counts probes so we give up after kMgmtConnectAttempts.
			BMessageRunner*		fMgmtPoll;
			int					fMgmtAttempt;
	// Random one-shot password the daemon uses to authenticate to the
	// openvpn management socket. Lives in a temp file passed to openvpn
	// via --management; sent as the first line on the socket so any
	// other local process that races us to the port gets disconnected.
			BString				fMgmtPassword;
			BString				fMgmtPasswordFile;

	// Route retry (pending CONNECTED) and watchdog (live CONNECTED). Both
	// runners are owned by the looper thread; NULL when inactive.
			BMessageRunner*		fRouteRetry;
			int					fRouteRetryAttempt;
			BString				fPendingServerIP;
			BString				fPendingDetail;
			BMessageRunner*		fRouteWatch;
	// The tunnel address still has to be assigned (the tunnel peer was not
	// known yet when CONNECTED arrived); the route retry picks it up.
			bool				fTunAddressPending;
	// How many looks of the watchdog to leave out.
			int32				fRouteWatchPause;
			int32				fRouteRepairFailures;
	// The "remote" lines of the profile.
			int32				fServerCount;
	// Since when openvpn looks a server up while our routes are in place.
			bigtime_t			fResolvingSince;
	// Written by the log reader as well, behind fScanLock.
			OpenVPNOptions		fOptions;
	// Whether the session carries everything; otherwise only fNetworks.
			bool				fCarriesAll;
			std::vector<AllowedRoute> fNetworks;
			TunnelDns::ServerList fDnsServers;	// that are in use
			BString				fDnsRoutesPeer;
	// Carrier default routes we removed other than the one openvpn reported
	// (a second interface, a gateway that changed on a DHCP renew), so
	// _RemoveRoutes can put them back when the session ends.
			CarrierRoutes		fCarrierRoutes;
};


#endif	// OPENVPN_BACKEND_H
