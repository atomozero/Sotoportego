/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef MAIN_WINDOW_H
#define MAIN_WINDOW_H


#include <Messenger.h>
#include <String.h>
#include <Window.h>

#include <vector>

#include "SessionStatus.h"
#include "VPNProfile.h"
#include "VPNStats.h"

class BButton;
class BColumnListView;
class BFilePanel;
class BMenuItem;
class BMessageRunner;
class BPath;
class BPopUpMenu;
class BStringView;
class BTabView;
class CheckView;
class HeaderView;
class ServersView;
class StatisticsView;


// Automation hooks: posting these to the main window runs the same connect /
// disconnect paths as the menu items. Used by the app's `hey` scripting suite
// so the two commands are drivable from a script or the command line.
static const uint32 kMsgAutomationConnect		= 'auCo';
static const uint32 kMsgAutomationDisconnect	= 'auDi';


// The main window. Like the CLI it is a client of the daemon: it subscribes
// over BMessage, shows what the daemon broadcasts and sends requests. No VPN
// logic lives here.
//
// From top to bottom: the menus, the banner that says whether the traffic is
// protected (HeaderView), the tabs Connections, Servers and Statistics, and a
// line of status.
class MainWindow : public BWindow {
public:
								MainWindow();
	virtual						~MainWindow();

	virtual	void				MessageReceived(BMessage* message);
	virtual	void				MenusBeginning();
	virtual	bool				QuitRequested();

private:
			void				_BuildLayout();
			BView*				_BuildConnectionsTab();
			void				_EnsureSubscribed();
			void				_HandleServiceLost();
			void				_ForgetIfMoved(const BString& name,
									const VPNProfile& next);

	// What the window shows, from fStatus, fStats and the selection.
			void				_HandleStatus(BMessage* message);
			void				_ShowError();
			void				_UpdateAll();
			void				_UpdateHeader();
			void				_UpdateRows();
			void				_UpdateChecks();
			void				_UpdateFigures();
			void				_UpdateStatusBar();
	// What a check would say if this profile were connected.
			BString				_Preview(SessionStatus::Check check,
									const VPNProfile& profile) const;
	// Adds a line of our own to the events.
			void				_Note(const char* text);
			void				_CopyReport();

	// Asking ip-api.com needs the user's consent, once.
			void				_AskLookup();
			void				_AllowLookup(bool allow);

	// Connect flow: get the saved secret or ask for one if the profile needs
	// it, then dispatch Connect.
			void				_BeginConnectFlow();
			void				_HandleKeyringResult(BMessage* message);
			void				_SendConnectWith(const char* username,
									const char* password,
									const char* authKey = NULL);
			void				_SendDisconnect();
	// Opens a Tailscale sign-in page found in the status detail, once per
	// distinct URL.
			void				_MaybeOpenAuthURL(const char* detail);
	// Caches the Tailscale peer list and passes it to its windows.
			void				_UpdatePeers(const BMessage* status);

			void				_ApplyProfileList(const BMessage* message);
			void				_RefreshProfileList();
			void				_RefreshLaunchMenu();
			void				_ShowAddMenu();
			void				_OpenImportPanel();
			void				_ImportFile(const entry_ref& ref);
			void				_CreateTailscaleProfile(const char* name,
									const char* controlURL,
									const char* authKey);
			bool				_MayReplace(const BString& name);
			void				_SaveProfile(const VPNProfile& profile,
									const char* oldName);
			void				_EditProfile();
			void				_ApplyEdit(const BMessage* message);
			void				_DeleteSelectedProfile();
			void				_ForgetSelectedPassword();
			const VPNProfile*	_SelectedProfile() const;

			void				_ToggleDeskbarIcon();

	// Returns the saved frame, or an invalid one.
			BRect				_LoadSettings();
			void				_SaveSettings() const;
	// One connection (by name) is started as soon as the window has both the
	// profile list and the daemon's status, unless a session is live already.
			void				_MaybeAutoConnect();
			void				_StopAutoConnect();
	// "Start at login": a link to the app in ~/config/settings/boot/launch,
	// which Haiku's UserBootscript opens at every login.
			bool				_LaunchAtLoginPath(BPath* path) const;
			bool				_LaunchesAtLogin() const;
			void				_ToggleLaunchAtLogin();

			BMessenger			fServer;
			SessionStatus		fStatus;
			VPNStats			fStats;

			HeaderView*			fHeader;
			BTabView*			fTabs;
			StatisticsView*		fStatistics;
			ServersView*		fServers;
			BColumnListView*	fList;
			BButton*			fEditButton;
			BButton*			fRemoveButton;
			BButton*			fActionButton;
			BPopUpMenu*			fAtLaunchMenu;
			CheckView*			fChecks[SessionStatus::CHECK_COUNT];
			BStringView*		fFigures[4];
			BStringView*		fStatusLeft;
			BStringView*		fStatusRight;
			BMenuItem*			fLaunchAtLoginItem;
			BMenuItem*			fDeskbarItem;
			BMenuItem*			fLookupItem;
			BMessageRunner*		fTicker;

			BFilePanel*			fImportPanel;
			std::vector<VPNProfile>	fProfiles;
			BString				fSelectedName;
			bool				fFillingList;

	// The profile of our last connect, and whether it used a saved password:
	// one that was refused is removed.
			BString				fLastConnectProfile;
			bool				fLastUsedStoredCredentials;
			BString				fLastAuthURL;

			BMessenger			fPeersWindow;
			BMessenger			fTopologyWindow;
			BMessage			fLastPeers;

			BString				fAutoConnectProfile;
			bool				fAutoConnectPending;
			BMessageRunner*		fAutoConnectTimer;	// waits for a network
			bool				fGotProfiles;
			bool				fGotStatus;
			bool				fAskedLookup;

	// All keystore access goes through a KeyringWorker looper, because
	// Haiku's keyring-access prompt can keep a BKeyStore call waiting for
	// as long as the user takes to answer it. fKeyringPending is set while
	// a connect waits for the saved secret of fKeyringProfile.
			BMessenger			fKeyring;
			bool				fKeyringPending;
			bool				fKeyringShown;		// the header says so
			BString				fKeyringProfile;
			BMessageRunner*		fKeyringSlowRunner;
};


#endif	// MAIN_WINDOW_H
