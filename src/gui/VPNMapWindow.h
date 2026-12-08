/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef VPN_MAP_WINDOW_H
#define VPN_MAP_WINDOW_H


#include <Messenger.h>
#include <String.h>
#include <Window.h>

#include <map>
#include <vector>

#include "MapView.h"
#include "VPNState.h"

class BBox;
class BButton;
class BColumnListView;
class BPopUpMenu;
class BStringView;
class MetricPill;


// Standalone window that hosts the world MapView and a side panel
// describing whichever server pin is currently selected: a one-click way to
// use a public VPNGate server. The daemon fetches the catalogue
// (kMsgVPNGateList); picking a pin, a cluster row or a country shows the
// server here, and Connect ships its .ovpn back (kMsgConnectVPNGate) with
// vpngate's public vpn/vpn credentials. "Save as profile" turns the server
// into a regular profile (kMsgSaveVPNGate) for the main window and
// auto-connect.
//
// The window keeps the whole catalogue in fCatalogue and rebuilds the map
// from it whenever the country / protocol filters change.
class VPNMapWindow : public BWindow {
public:
								VPNMapWindow();
	virtual						~VPNMapWindow();

	virtual	void				MessageReceived(BMessage* message);

private:
			void				_BuildLayout();
			void				_RefreshSidePanel();

	// Cluster drill-down: kMsgClusterSelected carries one repeated
	// (host, country, ping, score, sessions, logPolicy) tuple per
	// member; _ApplyCluster reads them all into fClusterList and shows
	// fClusterBox. Picking a row promotes that host to the live map
	// selection (via _PickClusterRow) so the Server panel + Connect
	// button keep working as for a single-pin click. The list hides
	// itself again on Close, on Disconnect-to-elsewhere, or when a
	// new single-pin click invalidates the previous cluster.
			void				_ApplyCluster(const BMessage* message);
			void				_PickClusterRow();
			void				_HideCluster();

	// Filters. _RebuildCountryMenu lists the catalogue's countries (with
	// server counts) in fCountryMenu; _ApplyFilters puts the servers that
	// pass both filters on the map, keeping the selection if it survives.
			void				_RebuildCountryMenu();
			void				_ApplyFilters();
			bool				_PassesFilters(const ServerPin& pin) const;
	// Best server (highest score, then lowest ping) among those passing the
	// filters in the given country, or NULL.
			const ServerPin*	_BestIn(const BString& countryShort) const;
			void				_SelectBestInCountry();
			void				_UpdateBestButton();
	// Country the "best" button works on: the selected server's, else the
	// country filter's.
			BString				_CurrentCountry() const;

	// Daemon plumbing.
			void				_EnsureDaemon();
			void				_RequestCatalogue(bool force);
			void				_ApplyCatalogue(BMessage* message);
			void				_BeginConnectFlow();
			void				_SendConnectWith(const char* user,
									const char* pass);
			void				_SaveAsProfile();
			void				_ShowConnectionState(VPNState state,
									const char* host, const char* detail);

			MapView*			fMap;
	// Drill-down list shown below the Server side panel when the user
	// clicks a cluster pin (count > 1 servers rendered onto the same
	// pixel). Hidden until kMsgClusterSelected lands. Row click sets the
	// chosen host as the live map selection so the Server panel + Connect
	// button work exactly as for a single-pin click.
			BBox*				fClusterBox;
			BColumnListView*	fClusterList;

			BStringView*		fHostValue;
			BStringView*		fCountryValue;
			BStringView*		fProtocolValue;
			MetricPill*			fPingValue;
			MetricPill*			fScoreValue;
			MetricPill*			fSessionsValue;
			BStringView*		fLogPolicyValue;
			BStringView*		fStatusBar;
			BButton*			fConnectButton;
			BButton*			fBestButton;
			BButton*			fSaveButton;

			BPopUpMenu*			fCountryMenu;
			BPopUpMenu*			fProtocolMenu;
	// Current filters: ISO-2 country code ("" = all) and "tcp" / "udp"
	// ("" = any).
			BString				fCountryFilter;
			BString				fProtocolFilter;
	// A connect was sent from this window and hasn't finished yet: status
	// broadcasts then drive the status bar.
			bool				fConnectStarted;

	// Messenger we use to talk to the daemon. Lazily resolved on first use
	// so we don't block opening the window when the server is slow.
			BMessenger			fServer;
	// Saves vpngate's public credentials for profiles made with "Save as
	// profile", off this thread (the keyring can prompt).
			BMessenger			fKeyring;
	// Every server of the last catalogue, filtered or not.
			std::vector<ServerPin>	fCatalogue;
	// host string -> base64 ovpn body, kept so that Connect can ship the
	// staging payload without re-fetching the whole catalogue.
			std::map<BString, BString>	fOvpnByHost;
};


#endif	// VPN_MAP_WINDOW_H
