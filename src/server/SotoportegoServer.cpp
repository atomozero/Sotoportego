/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "SotoportegoServer.h"

#include <Catalog.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <Message.h>
#include <MessageRunner.h>
#include <Notification.h>

#include <fcntl.h>
#include <sys/stat.h>

#include <Directory.h>
#include <Entry.h>
#include <File.h>
#include <FindDirectory.h>
#include <Path.h>

#include "CarrierRoutes.h"
#include "RouteTable.h"
#include "TunnelDns.h"
#include "GeoLookup.h"
#include "OpenVPNBackend.h"
#include "OpenVPNConfigParser.h"
#include "VPNGateConfig.h"
#include "VPNGateFetcher.h"
#include "WireGuardBackend.h"
#include "tailscale/TailscaleBackend.h"
#include "VPNProfile.h"
#include "VPNProtocol.h"
#include "VPNStats.h"


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Notifications"


// Internal 'what' for the geo-lookup result. Stays in this translation unit
// because no client should ever see it.
static const uint32 kMsgCountryResult	= 'sCty';
// Same idea but for the "home" geo lookup, fired off when no VPN is up so
// the map knows where to plant the "you are here" pin.
static const uint32 kMsgHomeGeoResult	= 'sHom';

// Internal 'what' fired by VPNGateFetcher once the catalogue is in (or once
// the fetch has failed). Carries the same payload as kMsgVPNGateList; we
// rewrap it before broadcasting.
static const uint32 kMsgVPNGateFetched = 'sVGr';

// Internal 'what' fired once a second by the auto-reconnect countdown timer.
static const uint32 kMsgReconnectTick = 'sRcT';

// Internal: time to compare the routing table with what we claim.
static const uint32 kMsgProtectionTick = 'sPrT';
static const bigtime_t kProtectionInterval = 1000000;

static const size_t kMaxEvents = 200;

static const char* const kServerSettings = "Sotoportego/server.settings";

// Auto-reconnect budget and backoff. After this many consecutive failed
// attempts we stop and leave the session Disconnected.
static const int32 kReconnectMaxAttempts = 5;

// Seconds to wait before the given 1-based attempt: 5s, doubling, capped at
// 60s (5, 10, 20, 40, 60).
static int32
reconnect_delay_seconds(int32 attempt)
{
	int32 d = 5;
	for (int32 i = 1; i < attempt && d < 60; i++)
		d *= 2;
	return d > 60 ? 60 : d;
}

// How long a successful catalogue stays warm before we ask vpngate again.
// Public-server churn is on the order of hours; an interactive user is more
// likely to want a snappier "Refresh" than a perpetually up-to-the-minute list.
static const bigtime_t kCatalogueTTL	= 10 * 60 * 1000000LL;	// 10 minutes

// Defined below (near _WriteVPNGateConfig); forward-declared so the earlier
// _StageImportedConfig / _RemoveStagedConfig can use them too.
static BString sanitize_filename(const char* name, const char* fallback);
static bool imported_config_dir(BPath& out);
static BString name_hash(const char* name);

// Identifier the notification server uses to update the same toast rather
// than stacking new ones for every transition.
static const char* const kNotificationGroup = "Sotoportego";
static const char* const kConnNotificationID = "soto-conn";


SotoportegoServer::SotoportegoServer()
	:
	BApplication(kServerSignature),
	fBackend(NULL),
	fOpenVPN(NULL),
	fWireGuard(NULL),
	fTailscale(NULL),
	fProfiles(),
	fLastState(VPN_STATE_DISCONNECTED),
	fSessionDropped(false),
	fAnnounceReconnect(false),
	fLastServerSummary(),
	fConnectedHost(),
	fHomeCountry(),
	fHomeIP(),
	fHomeLat(0.0f),
	fHomeLon(0.0f),
	fHomeLookupInFlight(false),
	fLookupDecided(false),
	fLookupAllowed(false),
	fExitCountry(),
	fExitIP(),
	fProtection(),
	fExpected(false),
	fProtectionLooked(0),
	fProtectionTimer(NULL),
	fConnectedSince(0),
	fRoutesRemoved(0),
	fEvents(),
	fCatalogueCache(),
	fCatalogueFetchedAt(0),
	fCatalogueFetchInFlight(false),
	fCataloguePending(),
	fReconnectProfile(),
	fReconnectUser(),
	fReconnectPass(),
	fUserInitiatedDisconnect(false),
	fReconnectArmed(false),
	fReconnectAttempt(0),
	fReconnectSecondsLeft(0),
	fReconnectWaitsForNetwork(false),
	fReconnectTimer(NULL)
{
	fProfiles.Load();
	_LoadSettings();
}


SotoportegoServer::~SotoportegoServer()
{
	delete fReconnectTimer;
	delete fProtectionTimer;
	// Once AddHandler() succeeds, the looper owns fBackend and deletes it as
	// part of its own teardown, so we must not delete it here.
}


void
SotoportegoServer::ReadyToRun()
{
	// One instance per backend type, both attached to the looper so each can
	// receive its own timer ticks and post events back to us. Only one is ever
	// live at a time; _HandleConnect points fBackend at the right one per
	// profile. We run on the looper thread here, so it's already locked.
	fOpenVPN = new OpenVPNBackend();
	AddHandler(fOpenVPN);
	fOpenVPN->SetObserver(BMessenger(this));

	fWireGuard = new WireGuardBackend();
	AddHandler(fWireGuard);
	fWireGuard->SetObserver(BMessenger(this));

	fTailscale = new TailscaleBackend();
	AddHandler(fTailscale);
	fTailscale->SetObserver(BMessenger(this));

	// Default active backend until a profile selects one, so GetStatus before
	// any connect returns a sane Disconnected snapshot.
	fBackend = fOpenVPN;

	// If the previous run crashed mid-session it left the default route
	// pointing at a dead tun device, which means the user has no internet
	// right now. Roll the routes back to whatever the session file recorded
	// so they're online again before they have to look up what we did.
	fOpenVPN->RecoverIfCrashed();
	fWireGuard->RecoverIfCrashed();
	fTailscale->RecoverIfCrashed();
	CarrierRoutes::RecoverIfCrashed();
	TunnelDns::Restore();

	// Kick off the first "where are we without a VPN?" lookup. The answer
	// lands later as kMsgHomeGeoResult and is folded into every subsequent
	// status broadcast so the map can plant a "you are here" pin.
	_KickHomeGeoLookup();

	BMessage tick(kMsgProtectionTick);
	fProtectionTimer = new BMessageRunner(BMessenger(this), &tick,
		kProtectionInterval);
	_UpdateProtection();

	printf("[server] Sotoportego daemon ready (%s)\n", kServerSignature);
}


void
SotoportegoServer::MessageReceived(BMessage* message)
{
	switch (message->what) {
		// --- Requests from clients -------------------------------------
		case kMsgConnect:
			_HandleConnect(message);
			break;
		case kMsgDisconnect:
			_HandleDisconnect(message);
			break;
		case kMsgSubscribe:
			_HandleSubscribe(message);
			break;
		case kMsgUnsubscribe:
			_HandleUnsubscribe(message);
			break;
		case kMsgGetStatus:
			_HandleGetStatus(message);
			break;
		case kMsgSaveProfile:
			_HandleSaveProfile(message);
			break;
		case kMsgDeleteProfile:
			_HandleDeleteProfile(message);
			break;
		case kMsgRequestVPNGate:
			_HandleRequestVPNGate(message);
			break;
		case kMsgConnectVPNGate:
			_HandleConnectVPNGate(message);
			break;

		case kMsgSaveVPNGate:
			_HandleSaveVPNGate(message);
			break;
		case kMsgSetExitNode:
		{
			// Route all traffic through the named Tailscale exit node (empty
			// clears it). Only the Tailscale backend honours this; others report
			// B_NOT_SUPPORTED.
			const char* key = NULL;
			if (message->FindString(kFieldExitNodeKey, &key) != B_OK)
				key = "";
			if (fBackend->SetExitNode(BString(key)) == B_NOT_SUPPORTED) {
				fprintf(stderr, "[server] exit node not supported by the active "
					"backend (%s)\n", fBackend->BackendName());
			}
			break;
		}

		case kMsgSetLookupAllowed:
			_HandleSetLookupAllowed(message);
			break;

		case kMsgProtectionTick:
			_HandleProtectionTick();
			break;

		// --- From a backend: something for the log -----------------------
		case kMsgEvents:
		{
			int32 event;
			BString text;
			if (message->FindInt32(kFieldEvent, &event) == B_OK
					&& message->FindString(kFieldEventText, &text) == B_OK) {
				if (event == VPN_EVENT_ROUTE_REMOVED)
					fRoutesRemoved++;
				_AddEvent((VPNEvent)event, text.String());
				// The count of removed routes, or the network used.
				BMessage update(kMsgProtectionUpdate);
				_AddProtection(&update);
				_Broadcast(&update);
			}
			break;
		}

		// --- Internal: VPNGate catalogue arrived from the fetcher --------
		case kMsgVPNGateFetched:
			_HandleVPNGateFetched(message);
			break;

		// --- Internal: auto-reconnect countdown tick ---------------------
		case kMsgReconnectTick:
			_HandleReconnectTick();
			break;

		// --- Events from the backend (we are its observer) -------------
		// The backend addresses these to us; we fan them out to clients.
		// The backend only knows about the VPN session itself, so we fold
		// in the home-geo and connected-host fields here -- otherwise the
		// map would lose the self pin and the connection arc on every
		// state change (the only path that carries them today is the
		// one-shot GetStatus reply via _FillStatus).
		case kMsgStatusUpdate:
			_HandleStatusForNotification(message);
			_UpdateProtection();
			_EnrichForBroadcast(message);
			_Broadcast(message);
			break;
		case kMsgStatsUpdate:
			_EnrichForBroadcast(message);
			_Broadcast(message);
			break;

		// --- Internal: country lookup result ---------------------------
		case kMsgCountryResult:
			_HandleCountryResult(message);
			break;
		case kMsgHomeGeoResult:
			_HandleHomeGeoResult(message);
			break;

		default:
			BApplication::MessageReceived(message);
			break;
	}
}


void
SotoportegoServer::_SelectBackend(VPNBackendType backendType)
{
	switch (backendType) {
		case VPN_BACKEND_WIREGUARD:
			fBackend = fWireGuard != NULL ? fWireGuard : fOpenVPN;
			break;
		case VPN_BACKEND_TAILSCALE:
			fBackend = fTailscale != NULL ? fTailscale : fOpenVPN;
			break;
		default:
			fBackend = fOpenVPN;
			break;
	}
}


void
SotoportegoServer::_HandleConnect(BMessage* message)
{
	if (fBackend == NULL)
		return;

	VPNProfile profile;
	BMessage archive;
	if (message->FindMessage(kFieldProfile, &archive) == B_OK)
		profile.Unarchive(archive);

	// Refuse a second connect while a session is already live -- the user must
	// disconnect first. Each backend guards its own Connect, but that wouldn't
	// catch starting a *different* backend on top of a live one.
	VPNState active = fBackend->State();
	if (active != VPN_STATE_DISCONNECTED && active != VPN_STATE_ERROR) {
		BMessage reply(kMsgStatusUpdate);
		_FillStatus(&reply);
		reply.AddString(kFieldDetail, "already connected; disconnect first");
		BMessenger client = _ClientFrom(message);
		if (client.IsValid())
			client.SendMessage(&reply);
		return;
	}

	// Route this connect to the backend the profile asks for.
	_SelectBackend(profile.fBackendType);

	// Validate the .ovpn path before handing it to the backend. Anyone on
	// the local box can send us a Connect with an arbitrary `fConfigPath`,
	// and we hand that path to openvpn via --config. Without these checks
	// a malicious local app could ask the daemon to launch openvpn with,
	// say, "/etc/shadow" -- openvpn would echo parse errors that quote the
	// file contents into our log. So: absolute path, no .. segments, file
	// must exist and be readable as us.
	//
	// Only OpenVPN and WireGuard consume a config file; Tailscale has none
	// (it's a name + control server), so skip the path gate for it -- an
	// empty path there is expected, not an attack.
	bool needsConfigFile = profile.fBackendType == VPN_BACKEND_OPENVPN
		|| profile.fBackendType == VPN_BACKEND_WIREGUARD;
	const BString& configPath = profile.fConfigPath;
	// Reject genuine parent-directory traversal -- a "/../" segment or a
	// trailing "/.." -- but not an innocent filename that merely contains
	// ".." (e.g. "server..ovpn"), which the old bare-substring test wrongly
	// refused. The path is already required to be absolute, so a leading
	// "../" can't occur.
	bool traversal = configPath.FindFirst("/../") >= 0
		|| configPath.EndsWith("/..");
	bool pathOk = configPath.Length() > 0 && configPath[0] == '/'
		&& !traversal;
	if (pathOk && access(configPath.String(), R_OK) != 0)
		pathOk = false;
	if (needsConfigFile && !pathOk) {
		printf("[server] connect rejected: bad config path '%s'\n",
			configPath.String());
		// A VPNGate connect optimistically recorded the host before getting
		// here; the connect never happened, so drop it or later broadcasts
		// would advertise a session we never started.
		fConnectedHost = "";
		BMessage reply(kMsgStatusUpdate);
		_FillStatus(&reply);
		reply.AddString(kFieldDetail,
			"profile config path is missing, not absolute, or unreadable");
		BMessenger client = _ClientFrom(message);
		if (client.IsValid())
			client.SendMessage(&reply);
		return;
	}

	// Forward any transient credentials to the backend before kicking the
	// connection off. These never get persisted; the backend wipes them in
	// Cleanup() when the session ends.
	const char* username = NULL;
	const char* password = NULL;
	if (message->FindString(kFieldUsername, &username) != B_OK)
		username = "";
	if (message->FindString(kFieldPassword, &password) != B_OK)
		password = "";
	if (username[0] != '\0' || password[0] != '\0')
		fBackend->SetCredentials(BString(username), BString(password));

	// A Tailscale pre-auth key rides in the same transient way: fold it into
	// the profile (which is never persisted) so the backend can register non-
	// interactively. Absent field means browser SSO, exactly as before.
	const char* authKey = NULL;
	if (message->FindString(kFieldAuthKey, &authKey) == B_OK && authKey != NULL
			&& authKey[0] != '\0')
		profile.fAuthKey = authKey;

	// A connect implies the sender wants updates.
	_HandleSubscribe(message);

	// Remember this connect so an unexpected drop can be retried, and reset
	// the backoff: a fresh user-initiated connect always starts from zero.
	_ArmReconnect(message, username, password);

	status_t result = fBackend->Connect(profile);
	if (result != B_OK) {
		printf("[server] connect rejected: %s\n", strerror(result));
		// Connect failed synchronously, so the backend never entered (and
		// will never leave) an ERROR/DISCONNECTED state -- the notification
		// path that normally clears fConnectedHost won't run. Clear it here
		// so a failed VPNGate connect doesn't leave the map arced to a host
		// with no live session.
		fConnectedHost = "";
		BMessage reply(kMsgStatusUpdate);
		_FillStatus(&reply);
		reply.AddString(kFieldDetail, strerror(result));
		BMessenger client = _ClientFrom(message);
		if (client.IsValid())
			client.SendMessage(&reply);
	}
}


void
SotoportegoServer::_HandleDisconnect(BMessage* /*message*/)
{
	// Mark this as intentional so the drop that follows isn't auto-retried,
	// and stop any countdown already ticking.
	fUserInitiatedDisconnect = true;
	fExpected = false;
	bool wasReconnecting = (fReconnectTimer != NULL);
	bool wasIdle = fBackend == NULL
		|| fBackend->State() == VPN_STATE_DISCONNECTED
		|| fBackend->State() == VPN_STATE_ERROR;
	_CancelReconnect();

	if (fBackend != NULL)
		fBackend->Disconnect();

	// Mid-countdown, or after a drop that isn't followed by another attempt,
	// the backend is already Disconnected and won't emit a fresh event: tell
	// clients ourselves that the session isn't wanted any more.
	if (wasReconnecting || wasIdle) {
		BMessage upd(kMsgStatusUpdate);
		upd.AddInt32(kFieldState, VPN_STATE_DISCONNECTED);
		_UpdateProtection();
		_EnrichForBroadcast(&upd);
		_Broadcast(&upd);
		if (wasReconnecting)
			_AddEvent(VPN_EVENT_DISCONNECTED);
		fLastState = VPN_STATE_DISCONNECTED;
		fConnectedHost = "";
	}
}


void
SotoportegoServer::_HandleSubscribe(BMessage* message)
{
	BMessenger client = _ClientFrom(message);
	if (!client.IsValid())
		return;

	for (size_t i = 0; i < fClients.size(); i++) {
		if (fClients[i] == client)
			return;	// already subscribed; idempotent
	}

	fClients.push_back(client);
	printf("[server] client subscribed (%zu total)\n", fClients.size());

	// Hand the new subscriber a snapshot of the profile list so it can
	// populate its UI without waiting for the first mutation.
	_SendProfileList(client);

	if (!fEvents.empty()) {
		BMessage events(kMsgEvents);
		for (size_t i = 0; i < fEvents.size(); i++) {
			events.AddInt32(kFieldEvent, fEvents[i].event);
			events.AddInt64(kFieldEventTime, fEvents[i].time);
			events.AddString(kFieldEventText, fEvents[i].text);
		}
		client.SendMessage(&events);
	}
}


void
SotoportegoServer::_HandleUnsubscribe(BMessage* message)
{
	BMessenger client = _ClientFrom(message);

	for (size_t i = 0; i < fClients.size(); i++) {
		if (fClients[i] == client) {
			fClients.erase(fClients.begin() + i);
			printf("[server] client unsubscribed (%zu total)\n",
				fClients.size());
			return;
		}
	}
}


void
SotoportegoServer::_HandleGetStatus(BMessage* message)
{
	BMessenger client = _ClientFrom(message);
	if (!client.IsValid())
		return;

	_UpdateProtection();
	BMessage reply(kMsgStatusUpdate);
	_FillStatus(&reply);
	client.SendMessage(&reply);
}


void
SotoportegoServer::_Broadcast(BMessage* message)
{
	// Iterate over a snapshot index and prune clients whose looper has gone
	// away (SendMessage returns an error for a dead target).
	for (size_t i = 0; i < fClients.size();) {
		if (fClients[i].SendMessage(message) == B_OK) {
			i++;
		} else {
			fClients.erase(fClients.begin() + i);
			printf("[server] dropped dead client (%zu total)\n",
				fClients.size());
		}
	}
}


void
SotoportegoServer::_FillStatus(BMessage* message)
{
	if (fBackend == NULL) {
		message->AddInt32(kFieldState, (int32)VPN_STATE_DISCONNECTED);
		return;
	}

	// The backend is at rest while we wait for the next attempt.
	VPNState state = fReconnectTimer != NULL
		? VPN_STATE_RECONNECTING : fBackend->State();
	message->AddInt32(kFieldState, (int32)state);
	_AddProtection(message);
	message->AddString(kFieldBackend, fBackend->BackendName());
	fBackend->Stats().Archive(message);

	_AddSession(message);

	BString localIP = fBackend->LocalIP();
	if (localIP.Length() > 0)
		message->AddString(kFieldLocalIP, localIP);
	BString remoteIP = fBackend->RemoteIP();
	if (remoteIP.Length() > 0)
		message->AddString(kFieldRemoteIP, remoteIP);

	if (state == VPN_STATE_CONNECTED && fExitCountry.Length() > 0)
		message->AddString(kFieldCountry, fExitCountry);
	if (state == VPN_STATE_CONNECTED && fExitIP.Length() > 0)
		message->AddString(kFieldExternalIP, fExitIP);

	// Peer list (Tailscale); a no-op for backends without peers.
	fBackend->FillPeers(*message);

	// Home geo (constant across status updates; cheap to fold in so a fresh
	// subscriber doesn't have to wait for the next disconnect to learn it).
	if (fHomeCountry.Length() > 0)
		message->AddString(kFieldHomeCountry, fHomeCountry);
	if (fHomeIP.Length() > 0)
		message->AddString(kFieldHomeIP, fHomeIP);
	if (fHomeLat != 0.0f || fHomeLon != 0.0f) {
		message->AddFloat(kFieldHomeLat, fHomeLat);
		message->AddFloat(kFieldHomeLon, fHomeLon);
	}

	// vpngate host the user is currently aimed at, if any. The map uses
	// this to draw the connection arc to the right pin.
	if (fConnectedHost.Length() > 0)
		message->AddString(kFieldConnectedHost, fConnectedHost);
}


// While a session is live, tells the clients which profile it uses
// (fReconnectProfile is the archived profile of the current connect) and since
// when it is connected, which not every backend counts.
void
SotoportegoServer::_AddSession(BMessage* message)
{
	int32 state;
	if (message->FindInt32(kFieldState, &state) == B_OK
			&& state != VPN_STATE_DISCONNECTED && state != VPN_STATE_ERROR
			&& !fReconnectProfile.IsEmpty()
			&& !message->HasMessage(kFieldConnectedProfile)) {
		message->AddMessage(kFieldConnectedProfile, &fReconnectProfile);
	}
	message->RemoveName(kFieldConnectedSince);
	message->AddInt64(kFieldConnectedSince, fConnectedSince);
}


void
SotoportegoServer::_EnrichForBroadcast(BMessage* message)
{
	_AddProtection(message);
	_AddSession(message);

	// Only adds fields that aren't already present, since the backend may
	// have set some of them (e.g. localIP/remoteIP). The map-relevant ones
	// (home position, connected host) the backend never knows about.
	// Presence checks use HasString/HasFloat: passing a NULL out-pointer to
	// FindString writes through it when the field exists, so it's the wrong
	// tool for "is this field present" and would crash the day one of these
	// fields actually is.
	if (!message->HasString(kFieldHomeCountry) && fHomeCountry.Length() > 0)
		message->AddString(kFieldHomeCountry, fHomeCountry);
	if (!message->HasString(kFieldHomeIP) && fHomeIP.Length() > 0)
		message->AddString(kFieldHomeIP, fHomeIP);
	if (!message->HasFloat(kFieldHomeLat)
			&& (fHomeLat != 0.0f || fHomeLon != 0.0f)) {
		message->AddFloat(kFieldHomeLat, fHomeLat);
		message->AddFloat(kFieldHomeLon, fHomeLon);
	}
	if (!message->HasString(kFieldConnectedHost) && fConnectedHost.Length() > 0)
		message->AddString(kFieldConnectedHost, fConnectedHost);

	// The backend's own status broadcasts (state changes, stats ticks) don't
	// carry the peer list -- only the one-shot _FillStatus replies do. Fold it
	// in here so every broadcast a client sees is consistent; otherwise the
	// peers window would be cleared each time a peerless state update arrives
	// (e.g. the CONNECTED "1 peer" notification). Guard against double-adding
	// on a message that already went through _FillStatus.
	if (fBackend != NULL && !message->HasMessage(kFieldPeer))
		fBackend->FillPeers(*message);
}


void
SotoportegoServer::_KickHomeGeoLookup()
{
	if (!fLookupAllowed || fHomeLookupInFlight)
		return;
	// Only resolve the home location when we are not currently routing
	// through a VPN -- otherwise ip-api answers with the VPN exit address
	// and we'd remember that as "home".
	if (fBackend != NULL && fBackend->State() != VPN_STATE_DISCONNECTED
			&& fBackend->State() != VPN_STATE_ERROR) {
		return;
	}
	fHomeLookupInFlight = true;
	GeoLookup::BackgroundLookup(BMessenger(this), kMsgHomeGeoResult);
}


void
SotoportegoServer::_HandleHomeGeoResult(BMessage* message)
{
	fHomeLookupInFlight = false;
	if (!fLookupAllowed)
		return;

	const char* country = NULL;
	const char* ip = NULL;
	float lat = 0.0f;
	float lon = 0.0f;
	message->FindString(GeoLookup::kFieldCountry, &country);
	message->FindString(GeoLookup::kFieldQueryIP, &ip);
	// GeoLookup only adds lat/lon when it has a real fix (it drops Null
	// Island), so field presence -- not a 0.0 sentinel -- is the correct
	// "did we get coordinates" test. Using presence also stops a legitimate
	// coord of exactly 0 (equator / prime meridian) from being discarded.
	bool haveLat = message->FindFloat(GeoLookup::kFieldLatitude, &lat) == B_OK;
	bool haveLon = message->FindFloat(GeoLookup::kFieldLongitude, &lon) == B_OK;

	bool changed = false;
	if (country != NULL && fHomeCountry != country) {
		fHomeCountry = country;
		changed = true;
	}
	if (ip != NULL && fHomeIP != ip) {
		fHomeIP = ip;
		changed = true;
	}
	if (haveLat && haveLon && (lat != fHomeLat || lon != fHomeLon)) {
		fHomeLat = lat;
		fHomeLon = lon;
		changed = true;
	}

	if (!changed)
		return;

	printf("[server] home geo: %s / %s / %.3f, %.3f\n",
		fHomeCountry.String(), fHomeIP.String(), fHomeLat, fHomeLon);

	// Refresh every subscriber so the map can update its self pin.
	BMessage update(kMsgStatusUpdate);
	_FillStatus(&update);
	_Broadcast(&update);
}


void
SotoportegoServer::_HandleSaveProfile(BMessage* message)
{
	BMessage archive;
	if (message->FindMessage(kFieldProfile, &archive) != B_OK) {
		printf("[server] save-profile rejected: missing profile payload\n");
		return;
	}

	VPNProfile profile;
	profile.Unarchive(archive);

	// Take our own copy of the referenced .ovpn so the profile survives the
	// user moving or deleting the file they imported from.
	_StageImportedConfig(profile);

	BString oldName;
	bool live = false;
	status_t result;
	if (message->FindString(kFieldProfileOldName, &oldName) == B_OK
			&& oldName.Length() > 0) {
		result = fProfiles.Replace(oldName.String(), profile);
		// The next attempt has to use the new settings.
		if (result == B_OK && fReconnectProfile.GetString(kFieldProfileName, "")
				== oldName) {
			fReconnectProfile.MakeEmpty();
			profile.Archive(&fReconnectProfile);
			fReconnectArmed = profile.fReconnect;
			live = true;
		}
	} else
		result = fProfiles.Save(profile);
	if (result != B_OK) {
		printf("[server] save-profile '%s' failed: %s\n",
			profile.fName.String(), strerror(result));
		return;
	}

	printf("[server] saved profile '%s' (%zu total)\n",
		profile.fName.String(), fProfiles.Count());
	_BroadcastProfileList();

	// Clients know the session by the name of its profile.
	if (live && fBackend != NULL && (fReconnectTimer != NULL
			|| (fBackend->State() != VPN_STATE_DISCONNECTED
				&& fBackend->State() != VPN_STATE_ERROR))) {
		BMessage update(kMsgStatusUpdate);
		_FillStatus(&update);
		_Broadcast(&update);
	}
}


void
SotoportegoServer::_StageImportedConfig(VPNProfile& profile)
{
	// Any file-backed profile (OpenVPN .ovpn or WireGuard .conf) gets its
	// config copied into our store; only in-memory profiles are exempt.
	if (profile.fConfigPath.Length() == 0)
		return;

	BPath dir;
	if (!imported_config_dir(dir))
		return;

	// Already in our store? Don't re-copy (e.g. a re-save of an
	// already-imported profile, or the very file we staged last time). The
	// trailing slash keeps a sibling dir with the same prefix from matching.
	BString storeDir(dir.Path());
	storeDir << "/";
	if (profile.fConfigPath.StartsWith(storeDir))
		return;

	if (create_directory(dir.Path(), 0755) != B_OK)
		return;

	// <sanitised-name>-<hash>.ovpn: the readable name aids debugging, the
	// hash of the full name keeps two profiles whose names scrub to the same
	// string from clobbering each other's copy.
	BString safe = sanitize_filename(profile.fName.String(), "profile");
	safe << "-" << name_hash(profile.fName.String());
	BPath dest;
	bool taken = true;
	for (int32 number = 1; taken; number++) {
		BString file(safe);
		if (number > 1)
			file << "-" << number;
		file << ".ovpn";
		dest.SetTo(dir.Path(), file.String());
		// Another profile has it when it was renamed since.
		taken = false;
		for (size_t i = 0; i < fProfiles.Count(); i++) {
			taken = taken || (fProfiles.At(i).fName != profile.fName
				&& fProfiles.At(i).fConfigPath == dest.Path());
		}
	}

	BFile src(profile.fConfigPath.String(), B_READ_ONLY);
	if (src.InitCheck() != B_OK) {
		// Can't read the source: keep the original path so the profile is at
		// least usable while the source file still exists.
		printf("[server] stage-config: cannot read '%s'\n",
			profile.fConfigPath.String());
		return;
	}
	BFile out(dest.Path(), B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
	if (out.InitCheck() != B_OK) {
		printf("[server] stage-config: cannot write '%s'\n", dest.Path());
		return;
	}

	char buffer[4096];
	ssize_t got;
	while ((got = src.Read(buffer, sizeof(buffer))) > 0) {
		if (out.Write(buffer, got) != got) {
			printf("[server] stage-config: write error to '%s'\n", dest.Path());
			out.Unset();
			BEntry(dest.Path()).Remove();
			return;
		}
	}
	if (got < 0) {
		printf("[server] stage-config: read error from '%s'\n",
			profile.fConfigPath.String());
		out.Unset();
		BEntry(dest.Path()).Remove();
		return;
	}

	profile.fConfigPath = dest.Path();
	printf("[server] staged imported config -> %s\n", dest.Path());
}


void
SotoportegoServer::_RemoveStagedConfig(const BString& configPath)
{
	if (configPath.Length() == 0)
		return;

	BPath dir;
	if (!imported_config_dir(dir))
		return;
	BString storeDir(dir.Path());
	storeDir << "/";

	// Only ever delete files we staged ourselves (inside our config store).
	if (!configPath.StartsWith(storeDir))
		return;

	// Don't remove a copy another profile still points at. Two profile names
	// can sanitise to the same filename, so they'd share one staged file;
	// only delete it once nothing references it. Call this AFTER the profile
	// has left the store so it isn't counted here.
	for (size_t i = 0; i < fProfiles.Count(); i++) {
		if (fProfiles.At(i).fConfigPath == configPath)
			return;
	}

	if (BEntry(configPath.String()).Remove() == B_OK)
		printf("[server] removed staged config %s\n", configPath.String());
}


void
SotoportegoServer::_HandleDeleteProfile(BMessage* message)
{
	const char* name = NULL;
	if (message->FindString(kFieldProfileName, &name) != B_OK || name == NULL) {
		printf("[server] delete-profile rejected: missing profile name\n");
		return;
	}

	// Capture the config path before the profile leaves the store so we can
	// clean up a staged copy afterwards.
	BString configPath;
	for (size_t i = 0; i < fProfiles.Count(); i++) {
		if (fProfiles.At(i).fName == name) {
			configPath = fProfiles.At(i).fConfigPath;
			break;
		}
	}

	status_t result = fProfiles.Delete(name);
	if (result != B_OK) {
		printf("[server] delete-profile '%s' failed: %s\n",
			name, strerror(result));
		return;
	}

	_RemoveStagedConfig(configPath);

	printf("[server] deleted profile '%s' (%zu total)\n",
		name, fProfiles.Count());
	_BroadcastProfileList();
}


void
SotoportegoServer::_SendProfileList(BMessenger to) const
{
	if (!to.IsValid())
		return;

	BMessage list(kMsgListProfiles);
	fProfiles.ArchiveAll(&list);
	to.SendMessage(&list);
}


void
SotoportegoServer::_BroadcastProfileList()
{
	BMessage list(kMsgListProfiles);
	fProfiles.ArchiveAll(&list);
	_Broadcast(&list);
}


BString
SotoportegoServer::_ConnectedText() const
{
	BString text(fAnnounceReconnect
		? B_TRANSLATE("Connected again to %server%")
		: B_TRANSLATE("Connected to %server%"));
	text.ReplaceAll("%server%", fLastServerSummary.Length() > 0
		? fLastServerSummary.String() : "VPN");
	return text;
}


void
SotoportegoServer::_PostNotification(const char* title, const char* content,
	int32 type)
{
	BNotification notification((notification_type)type);
	notification.SetGroup(kNotificationGroup);
	notification.SetMessageID(kConnNotificationID);
	notification.SetTitle(title);
	notification.SetContent(content);
	notification.Send();
}


void
SotoportegoServer::_HandleStatusForNotification(BMessage* message)
{
	int32 stateValue = VPN_STATE_DISCONNECTED;
	message->FindInt32(kFieldState, &stateValue);
	VPNState newState = (VPNState)stateValue;

	// Auto-reconnect: an unexpected drop (openvpn exited, but the user didn't
	// ask to disconnect) turns this plain DISCONNECTED into a RECONNECTING
	// countdown. Rewrite the very message we're about to broadcast so clients
	// never flash "Disconnected" first.
	// The same goes for an attempt of ours that failed, unless trying again
	// can't help.
	const char* reason = NULL;
	if (message->FindString(kFieldDetail, &reason) != B_OK)
		reason = "";
	bool failedAttempt = newState == VPN_STATE_ERROR && fReconnectAttempt > 0
		&& strcmp(reason, "authentication failed") != 0;
	if ((newState == VPN_STATE_DISCONNECTED || failedAttempt)
			&& _StartReconnectCountdown()) {
		newState = VPN_STATE_RECONNECTING;
		BString detail = _ReconnectDetail();
		if (message->ReplaceInt32(kFieldState, newState) != B_OK)
			message->AddInt32(kFieldState, newState);
		if (message->ReplaceString(kFieldDetail, detail.String()) != B_OK)
			message->AddString(kFieldDetail, detail.String());
	}

	VPNState previous = fLastState;
	fLastState = newState;

	// Whenever the daemon ends up in a non-live state, drop the
	// connected-host record unconditionally. The notification logic
	// below still gates on the transition (so we don't post duplicate
	// "VPN disconnected" balloons), but the broadcast field has to be
	// cleared even when DISCONNECTED -> DISCONNECTED is just a status
	// echo, otherwise the map keeps drawing the arc to the previous pin
	// after the catalogue arrives.
	if (newState == VPN_STATE_DISCONNECTED || newState == VPN_STATE_ERROR) {
		fConnectedHost = "";
		fLastServerSummary = "";
	}

	if (newState == previous)
		return;
	_LogState(newState, previous, message);
	if (newState == VPN_STATE_CONNECTED) {
		fExpected = true;
		_NoteUse();
	}
	if (newState != VPN_STATE_CONNECTED) {
		fExitCountry = "";
		fExitIP = "";
	}

	// A live session just left Connected without the user asking: say so.
	// The tunnel is no longer guaranteed to carry traffic, and staying
	// silent here is what let a dropped session go unnoticed.
	if (previous == VPN_STATE_CONNECTED
			&& (newState == VPN_STATE_RECONNECTING
				|| newState == VPN_STATE_CONNECTING
				|| newState == VPN_STATE_AUTHENTICATING)) {
		fSessionDropped = true;
		// The backend tries again by itself, but the profile doesn't want it.
		if (!fReconnectArmed)
			fBackend->Disconnect();
		_PostNotification("Sotoportego",
			fReconnectArmed
				? B_TRANSLATE("The VPN connection was lost. Connecting again"
					B_UTF8_ELLIPSIS)
				: B_TRANSLATE("The VPN connection was lost."),
			B_IMPORTANT_NOTIFICATION);
	}

	switch (newState) {
		case VPN_STATE_CONNECTED:
		{
			if (previous != VPN_STATE_CONNECTED || fConnectedSince == 0)
				fConnectedSince = time(NULL);

			// A live tunnel resets the backoff budget so a later drop gets
			// the full retry allowance again.
			fReconnectAttempt = 0;

			// Build a one-line server summary up-front -- the geo-lookup
			// result needs the same line plus the country tag.
			const char* remote = NULL;
			if (message->FindString(kFieldRemoteIP, &remote) != B_OK)
				remote = NULL;
			fLastServerSummary = remote != NULL && *remote != '\0'
				? remote : "VPN";

			// Remember the verb: the country lookup re-posts this same
			// notification a moment later and must keep saying
			// "Reconnected", or a drop looks just like a manual connect.
			fAnnounceReconnect = fSessionDropped;
			fSessionDropped = false;
			BString content(_ConnectedText());
			_PostNotification("Sotoportego", content.String(),
				B_INFORMATION_NOTIFICATION);

			// Ask ip-api what country we appear to come from now that
			// traffic flows through the tunnel. The answer arrives later
			// as kMsgCountryResult.
			if (fLookupAllowed) {
				GeoLookup::BackgroundLookup(BMessenger(this),
					kMsgCountryResult);
			}
			break;
		}

		case VPN_STATE_DISCONNECTED:
		{
			fSessionDropped = false;
			// Only surface a notification when we just came back from an
			// active session; ignore the noop "still disconnected" cases.
			if (previous != VPN_STATE_CONNECTED
					&& previous != VPN_STATE_RECONNECTING
					&& previous != VPN_STATE_AUTHENTICATING
					&& previous != VPN_STATE_CONNECTING) {
				break;
			}
			_PostNotification("Sotoportego", B_TRANSLATE("The VPN is disconnected."),
				B_INFORMATION_NOTIFICATION);
			fLastServerSummary = "";
			fConnectedHost = "";
			// Routing is back on the carrier; refresh "home" so the map
			// reflects the user's actual position if they moved networks.
			_KickHomeGeoLookup();
			break;
		}

		case VPN_STATE_ERROR:
		{
			fSessionDropped = false;
			const char* detail = NULL;
			if (message->FindString(kFieldDetail, &detail) != B_OK)
				detail = NULL;
			BString content(B_TRANSLATE("The VPN connection failed."));
			if (detail != NULL && *detail != '\0')
				content << "\n" << detail;
			_PostNotification("Sotoportego", content.String(),
				B_ERROR_NOTIFICATION);
			fLastServerSummary = "";
			fConnectedHost = "";
			_KickHomeGeoLookup();
			break;
		}

		default:
			// Intermediate states (Connecting, Authenticating,
			// Reconnecting) don't pop notifications -- the GUI's header
			// already shows them and we don't want to flood the user.
			break;
	}
}


void
SotoportegoServer::_ArmReconnect(const BMessage* connectMessage,
	const char* user, const char* pass)
{
	// Snapshot everything a retry needs. Called on every user/map-initiated
	// connect, so a fresh manual connect also resets the backoff.
	_CancelReconnect();
	fReconnectProfile.MakeEmpty();
	connectMessage->FindMessage(kFieldProfile, &fReconnectProfile);
	fReconnectUser = (user != NULL) ? user : "";
	fReconnectPass = (pass != NULL) ? pass : "";
	fUserInitiatedDisconnect = false;
	fExpected = false;
	fRoutesRemoved = 0;
	fReconnectArmed = fReconnectProfile.GetBool(kFieldProfileReconnect, true);
	fReconnectAttempt = 0;
}


BString
SotoportegoServer::_ReconnectDetail() const
{
	if (fReconnectWaitsForNetwork)
		return "waiting for the network";
	BString detail;
	detail << "retry in " << fReconnectSecondsLeft << "s (attempt "
		<< fReconnectAttempt << "/" << kReconnectMaxAttempts << ")";
	return detail;
}


bool
SotoportegoServer::_StartReconnectCountdown()
{
	if (fUserInitiatedDisconnect || !fReconnectArmed
			|| fReconnectAttempt >= kReconnectMaxAttempts)
		return false;

	_CancelReconnect();		// drop any stale timer first
	fReconnectAttempt++;
	fReconnectSecondsLeft = reconnect_delay_seconds(fReconnectAttempt);
	BString text;
	text << fReconnectAttempt << "/" << kReconnectMaxAttempts;
	_AddEvent(VPN_EVENT_RETRY, text.String());

	BMessage tick(kMsgReconnectTick);
	fReconnectTimer = new BMessageRunner(BMessenger(this), &tick, 1000000LL);
	if (fReconnectTimer == NULL || fReconnectTimer->InitCheck() != B_OK) {
		_CancelReconnect();
		return false;
	}
	return true;
}


void
SotoportegoServer::_HandleReconnectTick()
{
	// A user Disconnect between ticks cancels the timer; guard anyway.
	if (fReconnectTimer == NULL || fUserInitiatedDisconnect)
		return;

	if (fReconnectSecondsLeft > 1) {
		fReconnectSecondsLeft--;
		_BroadcastReconnecting();
		return;
	}

	// Don't use the attempts up while there is no network at all.
	if (!RouteTable::HasDefault()) {
		if (!fReconnectWaitsForNetwork) {
			fReconnectWaitsForNetwork = true;
			_AddEvent(VPN_EVENT_WAITING);
			_BroadcastReconnecting();
		}
		return;
	}

	// Countdown hit zero: stop ticking and fire the attempt.
	_CancelReconnect();
	_AttemptReconnect();
}


void
SotoportegoServer::_AttemptReconnect()
{
	if (fBackend == NULL)
		return;

	VPNProfile profile;
	profile.Unarchive(fReconnectProfile);

	// Re-select the backend in case the last user action switched types.
	_SelectBackend(profile.fBackendType);

	if (fReconnectUser.Length() > 0 || fReconnectPass.Length() > 0)
		fBackend->SetCredentials(fReconnectUser, fReconnectPass);

	printf("[server] reconnect attempt %d/%d -> %s\n",
		(int)fReconnectAttempt, (int)kReconnectMaxAttempts,
		profile.fServer.String());

	// On success the backend drives CONNECTING -> ... and broadcasts state;
	// fReconnectAttempt is reset when CONNECTED lands.
	status_t result = fBackend->Connect(profile);
	if (result != B_OK) {
		// Couldn't even start openvpn. Fall back to another backoff cycle if
		// the budget allows; otherwise let the backend's ERROR stand.
		printf("[server] reconnect Connect() failed: %s\n", strerror(result));
		if (_StartReconnectCountdown())
			_BroadcastReconnecting();
	}
}


void
SotoportegoServer::_CancelReconnect()
{
	delete fReconnectTimer;
	fReconnectTimer = NULL;
	fReconnectSecondsLeft = 0;
	fReconnectWaitsForNetwork = false;
}


void
SotoportegoServer::_BroadcastReconnecting()
{
	BMessage upd(kMsgStatusUpdate);
	upd.AddInt32(kFieldState, VPN_STATE_RECONNECTING);
	upd.AddString(kFieldDetail, _ReconnectDetail().String());
	_EnrichForBroadcast(&upd);
	_Broadcast(&upd);
}


void
SotoportegoServer::_HandleCountryResult(BMessage* message)
{
	// The lookup may have failed silently; in that case we keep the
	// original "Connected to ..." text rather than overwrite it with
	// something less informative.
	if (fLastState != VPN_STATE_CONNECTED || !fLookupAllowed)
		return;

	const char* country = NULL;
	if (message->FindString(GeoLookup::kFieldCountry, &country) != B_OK
			|| country == NULL || *country == '\0') {
		country = "";
	}
	const char* externalIP = NULL;
	if (message->FindString(GeoLookup::kFieldQueryIP, &externalIP) != B_OK
			|| externalIP == NULL) {
		externalIP = "";
	}

	// Need at least one of the two to be useful.
	if (country[0] == '\0' && externalIP[0] == '\0')
		return;

	// Server on the first line, country alone on the second -- the
	// context makes the label redundant and the country is the part
	// the eye lands on.
	BString content(_ConnectedText());
	if (country != NULL && *country != '\0')
		content << "\n" << country;
	_PostNotification("Sotoportego", content.String(),
		B_INFORMATION_NOTIFICATION);

	// Also push a status update so subscribed clients (the GUI) can
	// surface the country / external IP in their own UI. Reuses
	// _FillStatus so the payload looks like any other status broadcast
	// plus the geo fields.
	fExitCountry = country;
	fExitIP = externalIP;
	BMessage update(kMsgStatusUpdate);
	_FillStatus(&update);
	_Broadcast(&update);
}


void
SotoportegoServer::_HandleSetLookupAllowed(BMessage* message)
{
	if (message->FindBool(kFieldLookupAllowed, &fLookupAllowed) != B_OK)
		return;
	fLookupDecided = true;
	_SaveSettings();

	if (!fLookupAllowed) {
		fHomeCountry = "";
		fHomeIP = "";
		fHomeLat = 0.0f;
		fHomeLon = 0.0f;
		fExitCountry = "";
		fExitIP = "";
	} else if (fLastState == VPN_STATE_CONNECTED)
		GeoLookup::BackgroundLookup(BMessenger(this), kMsgCountryResult);
	else
		_KickHomeGeoLookup();

	BMessage update(kMsgStatusUpdate);
	_FillStatus(&update);
	_Broadcast(&update);
}


void
SotoportegoServer::_LoadSettings()
{
	BPath path;
	if (find_directory(B_USER_SETTINGS_DIRECTORY, &path) != B_OK
			|| path.Append(kServerSettings) != B_OK) {
		return;
	}
	BFile file(path.Path(), B_READ_ONLY);
	BMessage settings;
	if (file.InitCheck() != B_OK || settings.Unflatten(&file) != B_OK)
		return;
	fLookupDecided = settings.FindBool(kFieldLookupAllowed, &fLookupAllowed)
		== B_OK;
}


void
SotoportegoServer::_SaveSettings() const
{
	BPath path;
	BPath directory;
	if (find_directory(B_USER_SETTINGS_DIRECTORY, &path) != B_OK
			|| path.Append(kServerSettings) != B_OK
			|| path.GetParent(&directory) != B_OK
			|| create_directory(directory.Path(), 0755) != B_OK) {
		return;
	}
	BMessage settings;
	if (fLookupDecided)
		settings.AddBool(kFieldLookupAllowed, fLookupAllowed);
	BFile file(path.Path(), B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
	if (file.InitCheck() != B_OK || settings.Flatten(&file) != B_OK)
		fprintf(stderr, "[server] could not save the settings\n");
}


bool
SotoportegoServer::_UpdateProtection()
{
	if (fBackend == NULL)
		return false;
	fProtectionLooked = system_time();
	Protection now;
	now.LookAtSystem();
	now.Judge(fBackend->State(), fBackend->CarriesAll(), fExpected);
	bool changed = now != fProtection;
	if (now.level != fProtection.level)
		printf("[server] protection: %s\n", protection_name(now.level));
	fProtection = now;
	return changed;
}


void
SotoportegoServer::_AddProtection(BMessage* message) const
{
	fProtection.Archive(*message);
	message->SetInt32(kFieldRoutesRemoved, fRoutesRemoved);
	BString carrier;
	if (fBackend != NULL)
		carrier = fBackend->Carrier();
	message->SetString(kFieldCarrier, carrier);
	if (fLookupDecided)
		message->SetBool(kFieldLookupAllowed, fLookupAllowed);
	if (fReconnectTimer != NULL) {
		message->SetInt32(kFieldRetrySeconds,
			fReconnectWaitsForNetwork ? -1 : fReconnectSecondsLeft);
	}
	if (fReconnectAttempt > 0) {
		BString attempt;
		attempt << fReconnectAttempt << "/" << kReconnectMaxAttempts;
		message->SetString(kFieldRetryAttempt, attempt);
	}
}


void
SotoportegoServer::_HandleProtectionTick()
{
	// Without a session only the interface of a client looks at it.
	if (!fExpected && fBackend->State() == VPN_STATE_DISCONNECTED)
		return;

	// The other backends send their counters by themselves.
	if (fBackend == fTailscale && fBackend->State() == VPN_STATE_CONNECTED) {
		BMessage stats(kMsgStatsUpdate);
		fBackend->Stats().Archive(&stats);
		_EnrichForBroadcast(&stats);
		_Broadcast(&stats);
	}

	if (system_time() - fProtectionLooked < kProtectionInterval / 2
			|| !_UpdateProtection()) {
		return;
	}
	BMessage update(kMsgProtectionUpdate);
	_AddProtection(&update);
	_Broadcast(&update);
}


void
SotoportegoServer::_AddEvent(VPNEvent event, const char* text)
{
	Event entry;
	entry.event = event;
	entry.time = time(NULL);
	entry.text = text;
	if (fEvents.size() >= kMaxEvents)
		fEvents.erase(fEvents.begin());
	fEvents.push_back(entry);

	BMessage message(kMsgEvents);
	message.AddInt32(kFieldEvent, entry.event);
	message.AddInt64(kFieldEventTime, entry.time);
	message.AddString(kFieldEventText, entry.text);
	_Broadcast(&message);
}


void
SotoportegoServer::_LogState(VPNState state, VPNState previous,
	const BMessage* message)
{
	// The attempts of the server itself are logged where they are counted.
	if (previous == VPN_STATE_CONNECTED && state != VPN_STATE_DISCONNECTED)
		_AddEvent(VPN_EVENT_LOST);

	switch (state) {
		case VPN_STATE_CONNECTING:
			if (previous == VPN_STATE_DISCONNECTED
					|| previous == VPN_STATE_ERROR) {
				_AddEvent(VPN_EVENT_CONNECTING,
					fReconnectProfile.GetString(kFieldProfileServer, ""));
			}
			break;
		case VPN_STATE_CONNECTED:
			_AddEvent(VPN_EVENT_CONNECTED,
				message->GetString(kFieldRemoteIP, ""));
			_UpdateProtection();
			if (fProtection.dnsInside || fBackend->CarriesAll()) {
				BString servers;
				for (size_t i = 0; i < fProtection.dnsServers.size(); i++) {
					servers << (i > 0 ? ", " : "")
						<< fProtection.dnsServers[i];
				}
				_AddEvent(fProtection.dnsInside
					? VPN_EVENT_DNS : VPN_EVENT_NO_DNS, servers.String());
			}
			break;
		case VPN_STATE_AUTHENTICATING:
			_AddEvent(VPN_EVENT_AUTHENTICATING);
			break;
		case VPN_STATE_DISCONNECTED:
			_AddEvent(VPN_EVENT_DISCONNECTED);
			break;
		case VPN_STATE_ERROR:
			_AddEvent(VPN_EVENT_ERROR, message->GetString(kFieldDetail, ""));
			break;
		default:
			break;
	}
}


// Remembers when the saved profile was used.
void
SotoportegoServer::_NoteUse()
{
	const char* name = fReconnectProfile.GetString(kFieldProfileName, "");
	for (size_t i = 0; i < fProfiles.Count(); i++) {
		if (fProfiles.At(i).fName != name)
			continue;
		VPNProfile profile = fProfiles.At(i);
		profile.fLastUsed = time(NULL);
		if (fProfiles.Save(profile) == B_OK)
			_BroadcastProfileList();
		break;
	}
}


BMessenger
SotoportegoServer::_ClientFrom(BMessage* message) const
{
	// Prefer an explicit client messenger; fall back to the message's reply
	// address so a bare request still gets answered.
	BMessenger client;
	if (message->FindMessenger(kFieldClient, &client) == B_OK
			&& client.IsValid()) {
		return client;
	}

	return message->ReturnAddress();
}


// --- VPNGate catalogue ----------------------------------------------------

void
SotoportegoServer::_HandleRequestVPNGate(BMessage* message)
{
	BMessenger client = _ClientFrom(message);
	if (!client.IsValid())
		return;

	// Honour the cache only if the requester didn't ask for a refresh.
	bool force = false;
	if (message->FindBool("force", &force) != B_OK)
		force = false;

	bigtime_t now = system_time();
	if (!force && fCatalogueFetchedAt > 0
			&& (now - fCatalogueFetchedAt) < kCatalogueTTL
			&& fCatalogueCache.CountNames(B_ANY_TYPE) > 0) {
		client.SendMessage(&fCatalogueCache);
		return;
	}

	fCataloguePending.push_back(client);
	if (!fCatalogueFetchInFlight)
		_KickVPNGateFetch();
}


void
SotoportegoServer::_KickVPNGateFetch()
{
	fCatalogueFetchInFlight = true;
	printf("[server] fetching VPNGate catalogue\n");
	VPNGateFetcher::BackgroundFetch(BMessenger(this), kMsgVPNGateFetched);
}


void
SotoportegoServer::_HandleVPNGateFetched(BMessage* message)
{
	fCatalogueFetchInFlight = false;

	// Build the reply once, then ship it to everyone waiting. Reusing
	// fCatalogueCache as the reply means a follow-up cache hit is just a
	// pointer pass.
	fCatalogueCache.MakeEmpty();
	fCatalogueCache.what = kMsgVPNGateList;

	BMessage entry;
	for (int32 i = 0; message->FindMessage(kFieldVPNGateServer, i, &entry)
			== B_OK; i++) {
		fCatalogueCache.AddMessage(kFieldVPNGateServer, &entry);
	}
	const char* error = NULL;
	if (message->FindString(kFieldError, &error) == B_OK && error != NULL)
		fCatalogueCache.AddString(kFieldError, error);

	fCatalogueFetchedAt = system_time();

	for (size_t i = 0; i < fCataloguePending.size(); i++)
		fCataloguePending[i].SendMessage(&fCatalogueCache);
	fCataloguePending.clear();
}


// Reduce a name to a safe filename component: ASCII alnum plus dot, dash and
// underscore; anything else becomes '_' so a crafted name can't walk out of
// the target directory ("../../etc/passwd"). Falls back to `fallback` when the
// input reduces to nothing.
static BString
sanitize_filename(const char* name, const char* fallback)
{
	BString safe;
	for (int32 i = 0; name != NULL && name[i] != '\0'; i++) {
		char c = name[i];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			|| (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
		safe << (ok ? c : '_');
	}
	if (safe.Length() == 0)
		safe = fallback;
	return safe;
}


// Fills `out` with the daemon's imported-config store dir
// ($B_USER_SETTINGS_DIRECTORY/Sotoportego/configs). Returns false if the
// settings directory can't be resolved.
static bool
imported_config_dir(BPath& out)
{
	if (find_directory(B_USER_SETTINGS_DIRECTORY, &out) != B_OK)
		return false;
	out.Append("Sotoportego");
	out.Append("configs");
	return true;
}


// 32-bit FNV-1a of `name`, as 8 lowercase hex chars. Appended to a staged
// config filename to disambiguate distinct profile names whose sanitised
// forms would otherwise collide (e.g. "US #1" and "US.#1" both scrub to
// "US__1"). Deterministic, so re-staging the same name overwrites its copy.
static BString
name_hash(const char* name)
{
	uint32 h = 2166136261u;
	for (int32 i = 0; name != NULL && name[i] != '\0'; i++) {
		h ^= (uint8)name[i];
		h *= 16777619u;
	}
	BString out;
	out.SetToFormat("%08x", (unsigned)h);
	return out;
}


BString
SotoportegoServer::_WriteVPNGateConfig(const char* host,
	const char* base64Body)
{
	if (host == NULL || base64Body == NULL)
		return BString();

	BPath dir;
	if (find_directory(B_USER_CACHE_DIRECTORY, &dir) != B_OK)
		return BString();
	dir.Append("Sotoportego");
	dir.Append("vpngate");
	create_directory(dir.Path(), 0755);

	// Name the cache file after the host (see sanitize_filename for why the
	// scrub matters).
	BString safe = sanitize_filename(host, "server");
	safe << ".ovpn";

	BPath out(dir.Path());
	out.Append(safe.String());

	std::string decoded;
	if (!VPNGateConfig::DecodeBase64(base64Body, decoded) || decoded.empty()) {
		printf("[server] vpngate: base64 decode failed for %s\n", host);
		return BString();
	}
	// The catalogue's configs leave auth-user-pass commented out; without it
	// openvpn never sends vpngate's vpn/vpn and the server says AUTH_FAILED.
	decoded = VPNGateConfig::WithAuthUserPass(decoded);

	BFile file(out.Path(), B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
	if (file.InitCheck() != B_OK)
		return BString();
	if (file.Write(decoded.data(), decoded.size()) != (ssize_t)decoded.size())
		return BString();

	return BString(out.Path());
}


void
SotoportegoServer::_HandleConnectVPNGate(BMessage* message)
{
	if (fBackend == NULL)
		return;

	const char* host = NULL;
	const char* base64 = NULL;
	const char* ccLong = NULL;
	if (message->FindString(kFieldVPNGateHost, &host) != B_OK || host == NULL
			|| message->FindString(kFieldVPNGateConfigBase64, &base64) != B_OK
			|| base64 == NULL) {
		printf("[server] connect-vpngate rejected: missing host/config\n");
		return;
	}
	message->FindString(kFieldVPNGateCountryLong, &ccLong);

	// Record the host now so the next status broadcast (and the geo
	// result that lands later) can carry it. Cleared by the disconnect
	// path below.
	fConnectedHost = host;

	BString configPath = _WriteVPNGateConfig(host, base64);
	if (configPath.Length() == 0) {
		// Staging failed, so the connect won't happen -- undo the optimistic
		// host record set just above.
		fConnectedHost = "";
		BMessage reply(kMsgStatusUpdate);
		_FillStatus(&reply);
		reply.AddString(kFieldDetail, "could not stage vpngate .ovpn");
		BMessenger client = _ClientFrom(message);
		if (client.IsValid())
			client.SendMessage(&reply);
		return;
	}

	// Synthesize a one-shot in-memory VPNProfile pointing at the staged
	// .ovpn and reuse the standard Connect message. This keeps the
	// backend ignorant of where the profile came from.
	VPNProfile profile;
	profile.fBackendType = VPN_BACKEND_OPENVPN;
	profile.fName << "VPNGate " << host;
	if (ccLong != NULL && ccLong[0] != '\0')
		profile.fName << " (" << ccLong << ")";
	profile.fServer = host;
	profile.fPort = 443;	// nominal; openvpn picks the real one from the .ovpn
	profile.fConfigPath = configPath;

	BMessage archive;
	profile.Archive(&archive);

	BMessage connect(kMsgConnect);
	connect.AddMessage(kFieldProfile, &archive);

	BMessenger client = _ClientFrom(message);
	if (client.IsValid())
		connect.AddMessenger(kFieldClient, client);
	const char* user = NULL;
	const char* pass = NULL;
	if (message->FindString(kFieldUsername, &user) == B_OK && user != NULL)
		connect.AddString(kFieldUsername, user);
	if (message->FindString(kFieldPassword, &pass) == B_OK && pass != NULL)
		connect.AddString(kFieldPassword, pass);

	_HandleConnect(&connect);
}


void
SotoportegoServer::_HandleSaveVPNGate(BMessage* message)
{
	const char* host = NULL;
	const char* base64 = NULL;
	const char* name = NULL;
	if (message->FindString(kFieldVPNGateHost, &host) != B_OK || host == NULL
			|| message->FindString(kFieldVPNGateConfigBase64, &base64) != B_OK
			|| base64 == NULL
			|| message->FindString(kFieldProfileName, &name) != B_OK
			|| name == NULL || name[0] == '\0') {
		printf("[server] save-vpngate rejected: missing host/config/name\n");
		return;
	}

	// Stage through the same path a map connect uses (so the saved config
	// gets the auth-user-pass fix too), then read it like an imported .ovpn
	// so the profile shows the real remote, port and protocol.
	BString cachePath = _WriteVPNGateConfig(host, base64);
	VPNProfile profile;
	if (cachePath.Length() == 0
			|| !OpenVPNConfigParser::ParseFile(cachePath.String(), profile)) {
		printf("[server] save-vpngate '%s': could not stage the config\n",
			host);
		return;
	}
	profile.fName = name;
	profile.fBackendType = VPN_BACKEND_OPENVPN;
	profile.fUsername = "vpn";	// vpngate's public credentials
	if (profile.fServer.Length() == 0)
		profile.fServer = host;

	// The cache file is rewritten on the next connect to this host; copy it
	// into the profile store so the profile owns a stable config.
	_StageImportedConfig(profile);

	status_t result = fProfiles.Save(profile);
	if (result != B_OK) {
		printf("[server] save-vpngate '%s' failed: %s\n", name,
			strerror(result));
		return;
	}
	printf("[server] saved vpngate profile '%s' (%s:%u %s)\n", name,
		profile.fServer.String(), profile.fPort, profile.fProtocol.String());
	_BroadcastProfileList();
}
