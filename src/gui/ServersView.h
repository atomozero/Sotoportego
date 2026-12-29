/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef SERVERS_VIEW_H
#define SERVERS_VIEW_H


#include <map>
#include <vector>

#include <Messenger.h>
#include <String.h>
#include <View.h>

#include "MapView.h"
#include "SessionStatus.h"

class BButton;
class BColumnListView;
class BPopUpMenu;
class BStringView;


// The "Servers" tab: the public servers of VPN Gate on a map, and the best ones
// of the chosen place in a list. The daemon fetches the catalogue
// (kMsgVPNGateList); connecting ships the server's .ovpn back
// (kMsgConnectVPNGate) with VPN Gate's public credentials. Saving turns the
// server into a regular connection (kMsgSaveVPNGate).
//
// The view keeps the whole catalogue and rebuilds the map from it whenever the
// filters change. The window passes on the messages of the daemon and the map.
class ServersView : public BView {
public:
								ServersView(const BMessenger& keyring);

	virtual	void				AttachedToWindow();
	virtual	void				MessageReceived(BMessage* message);

			void				SetServer(const BMessenger& server);
	// The tab came to the front: gets the catalogue the first time.
			void				Opened();
			void				SetStatus(const SessionStatus& status,
									const BMessage& message);
	// For the status bar of the window.
			const BString&		StatusText() const { return fStatusText; }

private:
			void				_RequestCatalogue(bool force);
			void				_ApplyCatalogue(const BMessage* message);
			void				_RebuildCountryMenu();
			void				_ApplyFilters();
			bool				_PassesFilters(const ServerPin& pin) const;

	// Fills the list with these servers, the best first, and marks `selected`.
			void				_ShowList(const char* title,
									std::vector<const ServerPin*>& pins,
									const BString& selected);
	// The list for the country, "" for the best of all.
			void				_ShowCountry(const BString& country,
									const BString& selected);
			void				_ShowCluster(const BMessage* message);
			void				_Pick(const BString& host, bool fromList);
			const ServerPin*	_Find(const BString& host) const;
			void				_UpdateButtons();
			void				_SetStatusText(const char* text);

			void				_Connect();
			void				_Save();

			BMessenger			fServer;
			BMessenger			fKeyring;
			MapView*			fMap;
			BPopUpMenu*			fCountryMenu;
			BPopUpMenu*			fProtocolMenu;
			BStringView*		fListTitle;
			BColumnListView*	fList;
			BStringView*		fLogPolicy;
			BButton*			fSaveButton;
			BButton*			fConnectButton;

			bool				fRequested;
			bool				fBusy;			// a session is live
			bool				fFilling;
			BString				fPicked;		// host
	// ISO-2 code ("" = all) and "tcp" / "udp" ("" = any).
			BString				fCountryFilter;
			BString				fProtocolFilter;
			BString				fStatusText;
			std::vector<ServerPin>	fCatalogue;
	// host -> base64 of its .ovpn.
			std::map<BString, BString>	fOvpnByHost;
};


// Sent to the window when StatusText() changed.
static const uint32 kMsgServersStatus = 'svSt';


#endif	// SERVERS_VIEW_H
