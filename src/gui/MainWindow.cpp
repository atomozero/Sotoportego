/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "MainWindow.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include <algorithm>
#include <string>

#include <Alert.h>
#include <Application.h>
#include <Button.h>
#include <Catalog.h>
#include <Clipboard.h>
#include <ColumnListView.h>
#include <DateFormat.h>
#include <Directory.h>
#include <Entry.h>
#include <File.h>
#include <FilePanel.h>
#include <FindDirectory.h>
#include <LayoutBuilder.h>
#include <MenuBar.h>
#include <MenuField.h>
#include <MenuItem.h>
#include <MessageRunner.h>
#include <Path.h>
#include <PopUpMenu.h>
#include <Roster.h>
#include <StringView.h>
#include <TabView.h>
#include <TimeFormat.h>
#include <Url.h>

#include "CredentialsWindow.h"
#include "DeskbarIcon.h"
#include "HeaderView.h"
#include "KeyringWorker.h"
#include "OpenVPNConfigParser.h"
#include "OpenVPNOptions.h"
#include "PeersWindow.h"
#include "ProfileWindow.h"
#include "RouteTable.h"
#include "ServersView.h"
#include "StatisticsView.h"
#include "TailscaleWindow.h"
#include "TopologyWindow.h"
#include "VaporettoWindow.h"
#include "VPNProtocol.h"
#include "VPNStats.h"
#include "Widgets.h"
#include "WireGuardConfigParser.h"
#include "WireGuardRoutes.h"


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Main window"


static const uint32 kMsgPrimaryAction		= 'gAct';
static const uint32 kMsgConnectAction		= 'gCon';
static const uint32 kMsgDisconnectAction	= 'gDis';
static const uint32 kMsgAddMenu				= 'gAdM';
static const uint32 kMsgImport				= 'gAdd';
static const uint32 kMsgEditProfile			= 'gEdt';
static const uint32 kMsgRemoveProfile		= 'gRem';
static const uint32 kMsgProfileSelected		= 'gSel';
static const uint32 kMsgImportRefs			= 'gImp';
static const uint32 kMsgCredentialsOK		= 'gCrO';
static const uint32 kMsgCredentialsCancel	= 'gCrC';
static const uint32 kMsgVaporetto			= 'gVap';
static const uint32 kMsgForgetPassword		= 'gFor';
static const uint32 kMsgToggleDeskbar		= 'gDIn';
static const uint32 kMsgShowTab				= 'gTab';	// "tab"
static const uint32 kMsgTabShown			= 'gTbS';
static const uint32 kMsgSecondTick			= 'gUpT';
static const uint32 kMsgAtLaunch			= 'gAuC';	// "profile"
static const uint32 kMsgAutoConnectTick		= 'gAuT';
static const uint32 kMsgToggleLaunchAtLogin	= 'gLaL';
static const uint32 kMsgKeyringResult		= 'gKyR';	// KeyringWorker answer
static const uint32 kMsgKeyringSlow			= 'gKyS';	// keyring still busy
static const uint32 kMsgAddTailscale		= 'gTsA';	// open the Tailscale dialog
static const uint32 kMsgTailscaleOK			= 'gTsO';	// dialog -> create profile
static const uint32 kMsgTailscaleSignup		= 'gTsS';
static const uint32 kMsgTailscaleAdmin		= 'gTsD';
static const uint32 kMsgSupportForum		= 'gSuF';
static const uint32 kMsgShowPeers			= 'gTsP';
static const uint32 kMsgShowTopology		= 'gTsM';
static const uint32 kMsgToggleLookup		= 'gLok';
static const uint32 kMsgLookupAnswer		= 'gLoA';	// the consent alert

static const char* const kGuiSettingsFile	= "gui.settings";
static const char* const kFieldAutoConnect	= "autoconnect_profile";
static const char* const kFieldFrame		= "frame";
static const char* const kLaunchLinkName	= "Sotoportego";

enum { TAB_CONNECTIONS, TAB_SERVERS, TAB_STATISTICS };

enum {
	COLUMN_NAME,
	COLUMN_STATE,
	COLUMN_KIND,
	COLUMN_SERVER,
	COLUMN_TRAFFIC,
	COLUMN_LAST_USED
};

// Where a new user goes to create a Tailscale account (opens in the browser).
// Tailscale has no email/password signup: an account is created by signing in
// with an identity provider (Google, Microsoft, GitHub, ...) the first time.
// This is the canonical start page; already-signed-in users get redirected to
// their admin console.
static const char* const kTailscaleSignupURL = "https://login.tailscale.com/start";
static const char* const kTailscaleAdminURL = "https://console.tailscale.com/admin";
static const char* const kForumURL =
	"https://forum.desktoponfire.com/d/17-sotoportego-a-native-vpn-client-for-haiku/";

static const char* const kDash = "\xe2\x80\x94";


// Open a URL in the user's default browser. Uses BUrl's preferred-application
// path rather than be_roster->Launch("application/x-vnd.Be-URL.https", ...):
// the latter reports "Application could not be found" on stock Haiku because
// nothing is registered under that handler MIME, whereas BUrl resolves the
// https scheme correctly. Returns true on success.
static bool
open_url(const char* url)
{
	if (url == NULL || *url == '\0')
		return false;
	BUrl parsed(url, true);
	return parsed.OpenWithPreferredApplication(false) == B_OK;
}


static BString
named(const char* pattern, const BString& name)
{
	BString text(pattern);
	text.ReplaceAll("%name%", name);
	return text;
}


static void
show_alert(const char* text, alert_type type = B_INFO_ALERT)
{
	BAlert* alert = new BAlert("Sotoportego", text, B_TRANSLATE("OK"), NULL,
		NULL, B_WIDTH_AS_USUAL, type);
	alert->SetFlags(alert->Flags() | B_CLOSE_ON_ESCAPE);
	alert->Go(NULL);
}


static bool
confirm(const char* text, const char* action)
{
	BAlert* alert = new BAlert("Sotoportego", text, B_TRANSLATE("Cancel"),
		action);
	alert->SetShortcut(0, B_ESCAPE);
	return alert->Go() == 1;
}


static const char*
backend_name(VPNBackendType type)
{
	switch (type) {
		case VPN_BACKEND_WIREGUARD:
			return "WireGuard";
		case VPN_BACKEND_TAILSCALE:
			return "Tailscale";
		case VPN_BACKEND_IPSEC:
			return "IPSec";
		default:
			return "OpenVPN";
	}
}


static BString
server_text(const VPNProfile& profile)
{
	if (profile.fServer.Length() == 0)
		return kDash;
	BString text(profile.fServer);
	if (profile.fBackendType != VPN_BACKEND_TAILSCALE)
		text << ":" << (uint32)profile.fPort;
	return text;
}


static BString
networks_text(const std::vector<BString>& networks)
{
	BString text;
	for (size_t i = 0; i < networks.size() && i < 3; i++)
		text << (i > 0 ? ", " : "") << networks[i];
	if (networks.size() > 3)
		text << B_UTF8_ELLIPSIS;
	return text;
}


static int
prefix_of(const BString& mask)
{
	unsigned int part[4] = { 0, 0, 0, 0 };
	sscanf(mask.String(), "%u.%u.%u.%u", &part[0], &part[1], &part[2],
		&part[3]);
	return __builtin_popcount((part[0] << 24) | (part[1] << 16)
		| (part[2] << 8) | part[3]);
}


// What the file of the profile wants in the tunnel, in words, and whether that
// is everything.
static BString
what_profile_asks(const VPNProfile& profile, bool& outAll)
{
	outAll = false;
	std::vector<BString> networks;
	if (profile.fBackendType == VPN_BACKEND_TAILSCALE)
		return B_TRANSLATE("only my devices");

	if (profile.fBackendType == VPN_BACKEND_WIREGUARD) {
		WireGuardConfig config;
		WireGuardConfigParser::ParseFile(profile.fConfigPath, config);
		std::vector<AllowedRoute> routes;
		std::vector<BString> ipv6;
		WireGuardRoutes::ParseAllowedIPs(config.peer.allowedIPs, routes, ipv6);
		for (size_t i = 0; i < routes.size(); i++) {
			outAll = outAll || routes[i].isDefault;
			networks.push_back(BString(routes[i].net) << "/"
				<< prefix_of(routes[i].mask));
		}
		if (networks.empty())
			return B_TRANSLATE("nothing");
	} else {
		std::string text;
		BFile file(profile.fConfigPath, B_READ_ONLY);
		char buffer[4096];
		ssize_t got;
		while (file.InitCheck() == B_OK && text.size() < 256 * 1024
				&& (got = file.Read(buffer, sizeof(buffer))) > 0) {
			text.append(buffer, got);
		}
		OpenVPNOptions options;
		options.ScanProfile(text);
		outAll = options.WantsAll();
		std::vector<std::string> found = options.Networks();
		for (size_t i = 0; i < found.size(); i++)
			networks.push_back(found[i].c_str());
		if (networks.empty() && !outAll)
			return B_TRANSLATE("what the server says");
	}
	return outAll ? BString(B_TRANSLATE("everything"))
		: networks_text(networks);
}


static BString
last_used_text(int64 when)
{
	if (when <= 0)
		return B_TRANSLATE_COMMENT("never", "last use of a connection");
	time_t now = time(NULL);
	struct tm then;
	struct tm today;
	time_t used = (time_t)when;
	localtime_r(&used, &then);
	localtime_r(&now, &today);
	today.tm_hour = 0;
	today.tm_min = 0;
	today.tm_sec = 0;
	time_t midnight = mktime(&today);
	today.tm_mday--;
	time_t yesterday = mktime(&today);

	BString clock;
	BTimeFormat().Format(clock, used, B_SHORT_TIME_FORMAT);
	BString text;
	if (used >= midnight)
		text = B_TRANSLATE("today, %time%");
	else if (used >= yesterday)
		text = B_TRANSLATE("yesterday, %time%");
	else {
		BDateFormat().Format(text, used, B_MEDIUM_DATE_FORMAT);
		return text;
	}
	text.ReplaceAll("%time%", clock);
	return text;
}


// #pragma mark - ConnectionRow, MainTabs


class ConnectionRow : public BRow {
public:
	ConnectionRow(const VPNProfile& profile)
		:
		BRow(ceilf(be_plain_font->Size() * 1.9f)),
		fName(profile.fName),
		fLastUsed(last_used_text(profile.fLastUsed))
	{
		bool all;
		BString asks = what_profile_asks(profile, all);
		if (profile.fBackendType == VPN_BACKEND_OPENVPN
				&& profile.fRouting != PROFILE_ROUTING_PROFILE) {
			asks = B_TRANSLATE("everything");
		}
		fTraffic = asks;
		// BRow only takes a field right after the last one it has.
		SetField(new BStringField(profile.fName), COLUMN_NAME);
		SetField(new BadgeField("", TONE_NEUTRAL), COLUMN_STATE);
		SetField(new BStringField(backend_name(profile.fBackendType)),
			COLUMN_KIND);
		SetField(new BStringField(server_text(profile)), COLUMN_SERVER);
		SetState(NULL);
	}

	const BString& Name() const { return fName; }

	// The live columns: those of the session, or of a connection at rest.
	void SetState(const SessionStatus* status)
	{
		BString state(B_TRANSLATE("Ready"));
		BString traffic(fTraffic);
		BString used(fLastUsed);
		Tone tone = TONE_NEUTRAL;
		if (status != NULL) {
			used = B_TRANSLATE_COMMENT("now", "last use of a connection");
			state = B_TRANSLATE("Connecting");
			if (status->state == VPN_STATE_CONNECTED) {
				state = B_TRANSLATE("Connected");
				tone = status->StatusTone();
				if (status->protection.level == PROTECTION_FULL
						|| status->protection.level == PROTECTION_PARTIAL) {
					traffic = B_TRANSLATE("everything");
				} else if (status->protection.level == PROTECTION_NETWORKS
						&& status->profile.fBackendType
							!= VPN_BACKEND_TAILSCALE) {
					traffic = networks_text(status->protection.networks);
				}
			} else if (status->protection.level == PROTECTION_EXPOSED
					|| status->protection.level == PROTECTION_BLOCKED) {
				state = B_TRANSLATE_COMMENT("Dropped",
					"a connection that was lost");
				tone = TONE_BAD;
			}
		}
		SetField(new BadgeField(state, tone), COLUMN_STATE);
		SetField(new BStringField(traffic), COLUMN_TRAFFIC);
		SetField(new BStringField(used), COLUMN_LAST_USED);
	}

private:
	BString	fName;
	BString	fTraffic;
	BString	fLastUsed;
};


class MainTabs : public BTabView {
public:
	MainTabs()
		:
		BTabView("tabs", B_WIDTH_FROM_LABEL)
	{
	}

	virtual void Select(int32 index)
	{
		BTabView::Select(index);
		if (Window() != NULL)
			Window()->PostMessage(kMsgTabShown);
	}
};


// #pragma mark - MainWindow


MainWindow::MainWindow()
	:
	BWindow(BRect(60, 60, 1040, 600), "Sotoportego", B_TITLED_WINDOW,
		B_AUTO_UPDATE_SIZE_LIMITS | B_QUIT_ON_WINDOW_CLOSE),
	fServer(),
	fStatus(),
	fStats(),
	fHeader(NULL),
	fTabs(NULL),
	fStatistics(NULL),
	fServers(NULL),
	fList(NULL),
	fEditButton(NULL),
	fRemoveButton(NULL),
	fActionButton(NULL),
	fAtLaunchMenu(NULL),
	fStatusLeft(NULL),
	fStatusRight(NULL),
	fLaunchAtLoginItem(NULL),
	fDeskbarItem(NULL),
	fLookupItem(NULL),
	fTicker(NULL),
	fImportPanel(NULL),
	fProfiles(),
	fSelectedName(),
	fFillingList(false),
	fLastConnectProfile(),
	fLastUsedStoredCredentials(false),
	fAutoConnectProfile(),
	fAutoConnectPending(false),
	fAutoConnectTimer(NULL),
	fGotProfiles(false),
	fGotStatus(false),
	fAskedLookup(false),
	fKeyring(),
	fKeyringPending(false),
	fKeyringShown(false),
	fKeyringProfile(),
	fKeyringSlowRunner(NULL)
{
	KeyringWorker* keyring = new KeyringWorker();
	keyring->Run();
	fKeyring = BMessenger(keyring);
	BRect frame = _LoadSettings();
	fAutoConnectPending = fAutoConnectProfile.Length() > 0;
	_BuildLayout();
	if (frame.IsValid()) {
		MoveTo(frame.LeftTop());
		ResizeTo(frame.Width(), frame.Height());
	} else {
		BSize preferred = GetLayout()->PreferredSize();
		ResizeTo(std::max(980.0f, preferred.width),
			std::max(500.0f, GetLayout()->MinSize().height));
	}
	// The AC100 and other netbooks have 1024x600.
	MoveOnScreen(B_MOVE_IF_PARTIALLY_OFFSCREEN);
	_UpdateAll();
	_EnsureSubscribed();

	be_roster->StartWatching(BMessenger(this), B_REQUEST_LAUNCHED);

	BMessage tick(kMsgSecondTick);
	fTicker = new BMessageRunner(BMessenger(this), &tick, 1000000);
}


MainWindow::~MainWindow()
{
	be_roster->StopWatching(BMessenger(this));
	delete fTicker;
	delete fAutoConnectTimer;
	delete fKeyringSlowRunner;
	// Don't wait for the worker: it may be sitting on a keyring prompt.
	// Posting the quit lets it go once that returns.
	fKeyring.SendMessage(B_QUIT_REQUESTED);
	delete fImportPanel;
}


bool
MainWindow::QuitRequested()
{
	_SaveSettings();
	return BWindow::QuitRequested();
}


void
MainWindow::_BuildLayout()
{
	BMenu* fileMenu = new BMenu(B_TRANSLATE("File"));
	fileMenu->AddItem(new BMenuItem(B_TRANSLATE("Import a configuration file"
		B_UTF8_ELLIPSIS), new BMessage(kMsgImport), 'O'));
	fileMenu->AddSeparatorItem();
	fileMenu->AddItem(new BMenuItem(B_TRANSLATE("Quit"),
		new BMessage(B_QUIT_REQUESTED), 'Q'));

	BMenu* connectionMenu = new BMenu(B_TRANSLATE("Connections"));
	connectionMenu->AddItem(new BMenuItem(B_TRANSLATE("Connect"),
		new BMessage(kMsgConnectAction), 'K'));
	connectionMenu->AddItem(new BMenuItem(B_TRANSLATE("Disconnect"),
		new BMessage(kMsgDisconnectAction), 'D'));
	connectionMenu->AddSeparatorItem();
	connectionMenu->AddItem(new BMenuItem(B_TRANSLATE("Edit"
		B_UTF8_ELLIPSIS), new BMessage(kMsgEditProfile), 'E'));
	connectionMenu->AddItem(new BMenuItem(B_TRANSLATE("Remove"),
		new BMessage(kMsgRemoveProfile)));
	connectionMenu->AddItem(new BMenuItem(B_TRANSLATE("Forget the saved "
		"password"), new BMessage(kMsgForgetPassword)));
	connectionMenu->AddSeparatorItem();
	fLaunchAtLoginItem = new BMenuItem(B_TRANSLATE("Start Sotoportego at "
		"login"), new BMessage(kMsgToggleLaunchAtLogin));
	connectionMenu->AddItem(fLaunchAtLoginItem);

	BMenu* tailscaleMenu = new BMenu("Tailscale");
	tailscaleMenu->AddItem(new BMenuItem(B_TRANSLATE("Add a Tailscale network"
		B_UTF8_ELLIPSIS), new BMessage(kMsgAddTailscale), 'T'));
	tailscaleMenu->AddItem(new BMenuItem(B_TRANSLATE("Peers and exit node"
		B_UTF8_ELLIPSIS), new BMessage(kMsgShowPeers), 'P'));
	tailscaleMenu->AddItem(new BMenuItem(B_TRANSLATE("Map of the network"
		B_UTF8_ELLIPSIS), new BMessage(kMsgShowTopology), 'G'));
	tailscaleMenu->AddSeparatorItem();
	tailscaleMenu->AddItem(new BMenuItem(B_TRANSLATE("Create a Tailscale "
		"account" B_UTF8_ELLIPSIS), new BMessage(kMsgTailscaleSignup)));
	tailscaleMenu->AddItem(new BMenuItem(B_TRANSLATE("Open the admin console"
		B_UTF8_ELLIPSIS), new BMessage(kMsgTailscaleAdmin)));

	BMenu* viewMenu = new BMenu(B_TRANSLATE("View"));
	const char* const tabs[] = { B_TRANSLATE("Connections"),
		B_TRANSLATE("Servers"), B_TRANSLATE("Statistics") };
	for (int32 i = 0; i < 3; i++) {
		BMessage* show = new BMessage(kMsgShowTab);
		show->AddInt32("tab", i);
		viewMenu->AddItem(new BMenuItem(tabs[i], show, '1' + i));
	}
	viewMenu->AddSeparatorItem();
	viewMenu->AddItem(new BMenuItem(B_TRANSLATE("Zoom the map in"),
		new BMessage(kMsgZoomIn), '+'));
	viewMenu->AddItem(new BMenuItem(B_TRANSLATE("Zoom the map out"),
		new BMessage(kMsgZoomOut), '-'));
	viewMenu->AddItem(new BMenuItem(B_TRANSLATE("Show all servers"),
		new BMessage(kMsgZoomFit), 'F'));
	viewMenu->AddItem(new BMenuItem(B_TRANSLATE("Map images on or off"),
		new BMessage(kMsgToggleTiles)));
	viewMenu->AddSeparatorItem();
	fLookupItem = new BMenuItem(B_TRANSLATE("Show my external IP and "
		"position"), new BMessage(kMsgToggleLookup));
	viewMenu->AddItem(fLookupItem);
	fDeskbarItem = new BMenuItem(B_TRANSLATE("Icon in the Deskbar"),
		new BMessage(kMsgToggleDeskbar));
	viewMenu->AddItem(fDeskbarItem);

	BMenu* helpMenu = new BMenu(B_TRANSLATE("Help"));
	helpMenu->AddItem(new BMenuItem(B_TRANSLATE("Community forum"
		B_UTF8_ELLIPSIS), new BMessage(kMsgSupportForum)));
	helpMenu->AddItem(new BMenuItem(B_TRANSLATE("About Sotoportego"
		B_UTF8_ELLIPSIS), new BMessage(B_ABOUT_REQUESTED)));

	BMenuBar* menuBar = new BMenuBar("menubar");
	menuBar->AddItem(fileMenu);
	menuBar->AddItem(connectionMenu);
	menuBar->AddItem(tailscaleMenu);
	menuBar->AddItem(viewMenu);
	menuBar->AddItem(helpMenu);

	fHeader = new HeaderView("header");
	fHeader->SetEasterEggTarget(BMessenger(this), kMsgVaporetto);
	fActionButton = new BButton("actionButton", B_TRANSLATE("Connect"),
		new BMessage(kMsgPrimaryAction));
	fHeader->SetActionButton(fActionButton);

	fServers = new ServersView(fKeyring);
	fStatistics = new StatisticsView();
	fTabs = new MainTabs();
	fTabs->AddTab(_BuildConnectionsTab());
	fTabs->AddTab(fServers);
	fTabs->AddTab(fStatistics);
	for (int32 i = 0; i < 3; i++)
		fTabs->TabAt(i)->SetLabel(tabs[i]);

	BFont small = small_font();
	fStatusLeft = new BStringView("statusLeft", "");
	fStatusRight = new BStringView("statusRight", "");
	fStatusRight->SetAlignment(B_ALIGN_RIGHT);
	BStringView* const lines[] = { fStatusLeft, fStatusRight };
	for (int32 i = 0; i < 2; i++) {
		lines[i]->SetFont(&small);
		lines[i]->SetTruncation(B_TRUNCATE_END);
		lines[i]->SetExplicitMinSize(BSize(60, B_SIZE_UNSET));
		lines[i]->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));
	}

	BLayoutBuilder::Group<>(this, B_VERTICAL, 0)
		.Add(menuBar)
		.Add(fHeader)
		.AddGroup(B_VERTICAL, 0)
			.SetInsets(B_USE_SMALL_INSETS, B_USE_SMALL_INSETS,
				B_USE_SMALL_INSETS, 0)
			.Add(fTabs)
		.End()
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.SetInsets(B_USE_WINDOW_INSETS, B_USE_SMALL_SPACING,
				B_USE_WINDOW_INSETS, B_USE_SMALL_SPACING)
			.Add(fStatusLeft)
			.Add(fStatusRight)
		.End();
}


BView*
MainWindow::_BuildConnectionsTab()
{
	BView* tab = new BView("connections", B_WILL_DRAW);
	tab->SetViewUIColor(B_PANEL_BACKGROUND_COLOR);

	BButton* addButton = new BButton("add", B_TRANSLATE("Add"
		B_UTF8_ELLIPSIS), new BMessage(kMsgAddMenu));
	fEditButton = new BButton("edit", B_TRANSLATE("Edit" B_UTF8_ELLIPSIS),
		new BMessage(kMsgEditProfile));
	fRemoveButton = new BButton("remove", B_TRANSLATE("Remove"),
		new BMessage(kMsgRemoveProfile));
	fAtLaunchMenu = new BPopUpMenu("atLaunch");

	fList = new BColumnListView("connectionList", 0, B_FANCY_BORDER, true);
	const BFont* font = be_plain_font;
	fList->AddColumn(text_column(B_TRANSLATE("Name"), 210), COLUMN_NAME);
	fList->AddColumn(new BadgeColumn(B_TRANSLATE("State"), 110, 40, 300),
		COLUMN_STATE);
	fList->AddColumn(text_column(B_TRANSLATE("Type"),
		font->StringWidth("WireGuard") + 26), COLUMN_KIND);
	fList->AddColumn(text_column(B_TRANSLATE("Server"), 200), COLUMN_SERVER);
	fList->AddColumn(text_column(B_TRANSLATE("Traffic in the VPN"), 170),
		COLUMN_TRAFFIC);
	fList->AddColumn(text_column(B_TRANSLATE("Last used"), 130),
		COLUMN_LAST_USED);
	fList->SetLatchWidth(8);
	fList->SetSelectionMode(B_SINGLE_SELECTION_LIST);
	fList->SetSelectionMessage(new BMessage(kMsgProfileSelected));
	fList->SetInvocationMessage(new BMessage(kMsgConnectAction));
	fList->SetExplicitMinSize(BSize(400, 110));

	CardView* card = new CardView("card");
	for (int32 i = 0; i < SessionStatus::CHECK_COUNT; i++)
		fChecks[i] = new CheckView(NULL);
	const char* const captions[] = { B_TRANSLATE("Connected for"),
		B_TRANSLATE("IP in the tunnel"), B_TRANSLATE("Received"),
		B_TRANSLATE("Sent") };
	BLayoutBuilder::Group<> cardBuilder(card, B_VERTICAL,
		B_USE_DEFAULT_SPACING);
	cardBuilder.SetInsets(B_USE_DEFAULT_SPACING);
	BLayoutBuilder::Group<>::GroupBuilder checks
		= cardBuilder.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING);
	for (int32 i = 0; i < SessionStatus::CHECK_COUNT; i++)
		checks.Add(fChecks[i]);
	BLayoutBuilder::Group<>::GroupBuilder figures
		= cardBuilder.AddGroup(B_HORIZONTAL, B_USE_SMALL_SPACING);
	for (int32 i = 0; i < 4; i++) {
		BStringView* label = new BStringView(NULL, captions[i]);
		label->SetHighColor(muted_text_color());
		fFigures[i] = new BStringView(NULL, kDash);
		fFigures[i]->SetExplicitMinSize(BSize(70, B_SIZE_UNSET));
		figures.Add(label).Add(fFigures[i]);
	}
	figures.AddGlue();

	BLayoutBuilder::Group<>(tab, B_VERTICAL, B_USE_DEFAULT_SPACING)
		.SetInsets(B_USE_DEFAULT_SPACING)
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.Add(addButton)
			.Add(fEditButton)
			.Add(fRemoveButton)
			.AddGlue()
			.Add(new BMenuField("atLaunchField",
				B_TRANSLATE("Connect at launch:"), fAtLaunchMenu))
		.End()
		.Add(fList)
		.Add(card);
	return tab;
}


void
MainWindow::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgPrimaryAction:
			// Connects when idle, disconnects otherwise.
			if (fStatus.serviceLost)
				_EnsureSubscribed();
			else if (fStatus.IsIdle())
				_BeginConnectFlow();
			else
				_SendDisconnect();
			break;
		case B_SOME_APP_LAUNCHED:
			// The daemon runs again; it doesn't know this window yet.
			if (fStatus.serviceLost
					&& BString(kServerSignature).ICompare(
						message->GetString("be:signature", "")) == 0) {
				_EnsureSubscribed();
			}
			break;
		case kMsgConnectAction:
		case kMsgAutomationConnect:	// hey: `Sotoportego Connect`
			_BeginConnectFlow();
			break;
		case kMsgDisconnectAction:
		case kMsgAutomationDisconnect:	// hey: `Sotoportego Disconnect`
			_SendDisconnect();
			break;

		case kMsgCredentialsOK:
		{
			const char* user = message->GetString(kFieldUsername, "");
			const char* password = message->GetString(kFieldPassword, "");
			const VPNProfile* selected = _SelectedProfile();
			if (message->GetBool(kFieldRemember, false) && *password != '\0'
					&& selected != NULL) {
				KeyringWorker::Save(fKeyring, selected->fName,
					KeyringWorker::kPassword, user, password);
			}
			_SendConnectWith(user, password);
			break;
		}
		case kMsgCredentialsCancel:
			break;
		case kMsgKeyringResult:
			_HandleKeyringResult(message);
			break;
		case kMsgKeyringSlow:
			delete fKeyringSlowRunner;
			fKeyringSlowRunner = NULL;
			if (fKeyringPending) {
				fKeyringShown = true;
				_UpdateHeader();
				_Note(B_TRANSLATE("Waiting for access to the keyring: answer "
					"Haiku's question to go on"));
			}
			break;

		case kMsgVaporetto:
			(new VaporettoWindow())->Show();
			break;

		case kMsgAddMenu:
			_ShowAddMenu();
			break;
		case kMsgImport:
			_OpenImportPanel();
			break;
		case kMsgImportRefs:
		case B_SIMPLE_DATA:
		{
			entry_ref ref;
			for (int32 i = 0; message->FindRef("refs", i, &ref) == B_OK; i++)
				_ImportFile(ref);
			break;
		}
		case kMsgEditProfile:
			_EditProfile();
			break;
		case kMsgProfileEdited:
			_ApplyEdit(message);
			break;
		case kMsgRemoveProfile:
			_DeleteSelectedProfile();
			break;
		case kMsgForgetPassword:
			_ForgetSelectedPassword();
			break;
		case kMsgAtLaunch:
			fAutoConnectProfile = message->GetString("profile", "");
			_SaveSettings();
			break;
		case kMsgToggleLaunchAtLogin:
			_ToggleLaunchAtLogin();
			break;
		case kMsgToggleDeskbar:
			_ToggleDeskbarIcon();
			break;

		case kMsgProfileSelected:
		{
			if (fFillingList)
				break;
			ConnectionRow* row
				= dynamic_cast<ConnectionRow*>(fList->CurrentSelection());
			fSelectedName = row != NULL ? row->Name() : BString();
			_UpdateAll();
			break;
		}

		case kMsgShowTab:
			fTabs->Select(message->GetInt32("tab", 0));
			break;
		case kMsgTabShown:
			if (fTabs->Selection() == TAB_SERVERS) {
				fServers->Opened();
				_AskLookup();
			}
			_UpdateStatusBar();
			break;

		case kMsgZoomIn:
		case kMsgZoomOut:
		case kMsgZoomFit:
		case kMsgToggleTiles:
		case kMsgServerSelected:
		case kMsgClusterSelected:
		case kMsgVPNGateList:
			fServers->MessageReceived(message);
			break;
		case kMsgServersStatus:
			_UpdateStatusBar();
			break;

		case kMsgCopyReport:
			_CopyReport();
			break;
		case kMsgToggleLookup:
			_AllowLookup(!fStatus.lookupAllowed);
			break;
		case kMsgLookupAnswer:
			_AllowLookup(message->GetInt32("which", 1) == 0);
			break;

		case kMsgAddTailscale:
			(new TailscaleWindow(this, BMessenger(this), kMsgTailscaleOK))
				->Show();
			break;
		case kMsgTailscaleOK:
		{
			const char* name = message->GetString(kFieldTsName, "");
			if (*name != '\0') {
				_CreateTailscaleProfile(name,
					message->GetString(kFieldTsUrl, ""),
					message->GetString(kFieldTsAuthKey, ""));
			}
			break;
		}
		case kMsgTailscaleSignup:
			open_url(kTailscaleSignupURL);
			break;
		case kMsgTailscaleAdmin:
			open_url(kTailscaleAdminURL);
			break;
		case kMsgSupportForum:
			open_url(kForumURL);
			break;
		case kMsgShowPeers:
			// The messenger is invalid once the window is closed.
			if (!fPeersWindow.IsValid()) {
				PeersWindow* window = new PeersWindow(this);
				fPeersWindow = BMessenger(window);
				window->Show();
			}
			fLastPeers.what = kMsgPeersData;
			fPeersWindow.SendMessage(&fLastPeers);
			break;
		case kMsgShowTopology:
			if (!fTopologyWindow.IsValid()) {
				TopologyWindow* window = new TopologyWindow(this, fServer);
				fTopologyWindow = BMessenger(window);
				window->Show();
			}
			fLastPeers.what = kMsgPeersData;
			fTopologyWindow.SendMessage(&fLastPeers);
			break;
		case kMsgExitNodeRequest:
		{
			// The peers window asked to (de)select an exit node.
			BMessage set(kMsgSetExitNode);
			set.AddString(kFieldExitNodeKey,
				message->GetString(kFieldExitNodeKey, ""));
			set.AddMessenger(kFieldClient, BMessenger(this));
			fServer.SendMessage(&set);
			break;
		}

		case kMsgListProfiles:
			_ApplyProfileList(message);
			fGotProfiles = true;
			_MaybeAutoConnect();
			break;
		case kMsgStatusUpdate:
			_HandleStatus(message);
			fGotStatus = true;
			_MaybeAutoConnect();
			break;
		case kMsgProtectionUpdate:
			fStatus.Update(*message);
			fStatistics->SetStatus(fStatus);
			_UpdateAll();
			break;
		case kMsgStatsUpdate:
			fStats.Unarchive(*message);
			fStatistics->SetStats(fStats);
			break;
		case kMsgEvents:
			fStatistics->AddEvents(*message);
			break;

		case kMsgAutoConnectTick:
			_MaybeAutoConnect();
			break;
		case kMsgSecondTick:
			if (!fStatus.serviceLost && !fServer.IsValid())
				_HandleServiceLost();
			fStatistics->Tick();
			_UpdateFigures();
			break;

		case B_ABOUT_REQUESTED:
			be_app->PostMessage(B_ABOUT_REQUESTED);
			break;

		default:
			BWindow::MessageReceived(message);
			break;
	}
}


void
MainWindow::MenusBeginning()
{
	fLaunchAtLoginItem->SetMarked(_LaunchesAtLogin());
	fDeskbarItem->SetMarked(DeskbarIcon::IsInDeskbar());
	fLookupItem->SetMarked(fStatus.lookupAllowed);
	BWindow::MenusBeginning();
}


void
MainWindow::_EnsureSubscribed()
{
	be_roster->Launch(kServerSignature);
	for (int attempt = 0; attempt < 30; attempt++) {
		fServer = BMessenger(kServerSignature);
		if (fServer.IsValid())
			break;
		snooze(100000);
	}

	if (!fServer.IsValid()) {
		_HandleServiceLost();
		show_alert(B_TRANSLATE("The Sotoportego daemon doesn't answer.\n\n"
			"It is installed together with this program: install the package "
			"again, or restart the computer."), B_STOP_ALERT);
		return;
	}
	fServers->SetServer(fServer);

	BMessage subscribe(kMsgSubscribe);
	subscribe.AddMessenger(kFieldClient, BMessenger(this));
	fServer.SendMessage(&subscribe);
	BMessage status(kMsgGetStatus);
	status.AddMessenger(kFieldClient, BMessenger(this));
	fServer.SendMessage(&status);
}


void
MainWindow::_HandleServiceLost()
{
	fStatus.SetServiceLost();
	fStats = VPNStats();
	fStatistics->SetStatus(fStatus);
	fStatistics->SetStats(fStats);
	fServers->SetStatus(fStatus, BMessage());
	_UpdateAll();
	_Note(B_TRANSLATE("The Sotoportego service has stopped"));
}


// #pragma mark - what the window shows


void
MainWindow::_HandleStatus(BMessage* message)
{
	VPNState previous = fStatus.state;
	fStatus.Update(*message);
	fStats.Unarchive(*message);

	// Opened during a session: show that connection.
	if (!fGotStatus && fStatus.hasProfile) {
		fSelectedName = fStatus.profile.fName;
		_RefreshProfileList();
	}

	// A Tailscale sign-in reports its page in the detail.
	if (fStatus.state == VPN_STATE_AUTHENTICATING)
		_MaybeOpenAuthURL(fStatus.detail);

	fStatistics->SetStatus(fStatus);
	fStatistics->SetStats(fStats);
	fServers->SetStatus(fStatus, *message);
	_UpdatePeers(message);
	_UpdateAll();

	if (fStatus.state == VPN_STATE_ERROR && previous != VPN_STATE_ERROR
			&& fGotStatus) {
		_ShowError();
	}
}


void
MainWindow::_ShowError()
{
	// A saved password that was refused is dropped, so that the next attempt
	// asks instead of failing again.
	bool cleared = false;
	if (fLastUsedStoredCredentials && fLastConnectProfile.Length() > 0
			&& fStatus.detail.IFindFirst("authentication failed") >= 0) {
		KeyringWorker::Forget(fKeyring, fLastConnectProfile,
			KeyringWorker::kPassword);
		cleared = true;
	}
	fLastUsedStoredCredentials = false;

	BString text(B_TRANSLATE("The VPN connection failed."));
	if (fStatus.detail.Length() > 0)
		text << "\n\n" << fStatus.detail;
	if (cleared) {
		text << "\n\n" << B_TRANSLATE("The saved password was removed; you "
			"will be asked for it the next time you connect.");
	}
	show_alert(text, B_STOP_ALERT);
}


void
MainWindow::_UpdateAll()
{
	_UpdateHeader();
	_UpdateRows();
	_UpdateChecks();
	_UpdateFigures();
	_UpdateStatusBar();
	bool selected = _SelectedProfile() != NULL;
	fEditButton->SetEnabled(selected);
	fRemoveButton->SetEnabled(selected);
}


void
MainWindow::_UpdateHeader()
{
	BString label = fStatus.Label();
	BString sentence = fStatus.Sentence();
	Tone tone = fStatus.StatusTone();
	if (fStatus.IsIdle() && tone == TONE_NEUTRAL) {
		if (fKeyringShown) {
			label = B_TRANSLATE("Waiting");
			sentence = B_TRANSLATE("Haiku asks whether Sotoportego may read "
				"the saved password.");
		} else if (fAutoConnectTimer != NULL) {
			label = B_TRANSLATE("Waiting");
			sentence = named(B_TRANSLATE("Waiting for a network to connect to "
				"%name%. Traffic leaves without a VPN."), fAutoConnectProfile);
		}
	}
	fHeader->SetStatus(tone, label, sentence, fStatus.Note());

	bool idle = fStatus.IsIdle();
	fActionButton->SetLabel(fStatus.serviceLost ? B_TRANSLATE("Start again")
		: idle ? B_TRANSLATE("Connect")
		: fStatus.state == VPN_STATE_CONNECTED ? B_TRANSLATE("Disconnect")
		: B_TRANSLATE("Cancel"));
	fActionButton->SetEnabled(!idle || fStatus.serviceLost
		|| _SelectedProfile() != NULL);
}


void
MainWindow::_UpdateRows()
{
	for (int32 i = 0; i < fList->CountRows(); i++) {
		ConnectionRow* row = dynamic_cast<ConnectionRow*>(fList->RowAt(i));
		if (row == NULL)
			continue;
		bool live = row->Name() == fStatus.profile.fName
			&& (!fStatus.IsIdle() || fStatus.HasSession());
		row->SetState(live ? &fStatus : NULL);
		fList->UpdateRow(row);
	}
}


void
MainWindow::_UpdateChecks()
{
	const VPNProfile* selected = _SelectedProfile();
	for (int32 i = 0; i < SessionStatus::CHECK_COUNT; i++) {
		BString title;
		BString text;
		Tone tone = fStatus.GetCheck((SessionStatus::Check)i, title, text);
		// Without a session, tell what the selected connection would do.
		if (!fStatus.HasSession() && fStatus.IsIdle() && selected != NULL
				&& !fStatus.serviceLost)
			text = _Preview((SessionStatus::Check)i, *selected);
		fChecks[i]->Set(tone, title, text);
	}
}


BString
MainWindow::_Preview(SessionStatus::Check check, const VPNProfile& profile)
	const
{
	bool openVpn = profile.fBackendType == VPN_BACKEND_OPENVPN;
	bool all;
	BString asks = what_profile_asks(profile, all);
	if (openVpn && profile.fRouting != PROFILE_ROUTING_PROFILE)
		all = true;
	switch (check) {
		case SessionStatus::CHECK_TRAFFIC:
			if (all)
				return B_TRANSLATE("Everything will go through the VPN");
			return named(B_TRANSLATE("Through the VPN: %name%"), asks);
		case SessionStatus::CHECK_DNS:
			if (profile.fBackendType == VPN_BACKEND_TAILSCALE)
				return B_TRANSLATE("Those of your network");
			if (openVpn && !all && profile.fDns == PROFILE_DNS_DEFAULT)
				return B_TRANSLATE("As the server says");
			return profile.UsesVpnDns(all)
				? B_TRANSLATE("The servers of the VPN")
				: B_TRANSLATE("Those of your network");
		case SessionStatus::CHECK_IPV6:
			if (all) {
				return B_TRANSLATE("Will be stopped: the tunnel can't carry "
					"it");
			}
			return B_TRANSLATE("Leaves as usual");
		default:
			return profile.fReconnect ? B_TRANSLATE("Connects again")
				: B_TRANSLATE("Doesn't connect again");
	}
}


void
MainWindow::_UpdateFigures()
{
	bool connected = fStatus.state == VPN_STATE_CONNECTED;
	BString values[4] = { kDash, kDash, kDash, kDash };
	if (connected) {
		if (fStats.fConnectedSince > 0)
			values[0] = format_duration(time(NULL) - fStats.fConnectedSince);
		if (fStatus.localIP.Length() > 0)
			values[1] = fStatus.localIP;
		values[2] = format_bytes(fStats.fBytesIn);
		values[3] = format_bytes(fStats.fBytesOut);
	}
	for (int32 i = 0; i < 4; i++) {
		if (values[i] != fFigures[i]->Text())
			fFigures[i]->SetText(values[i]);
	}
}


void
MainWindow::_UpdateStatusBar()
{
	BString left;
	BString right;
	switch (fTabs->Selection()) {
		case TAB_SERVERS:
			left = fServers->StatusText();
			right = B_TRANSLATE("Data: vpngate.net");
			break;
		default:
			if (fProfiles.empty())
				left = B_TRANSLATE("No connections yet: click Add");
			else if (fProfiles.size() == 1)
				left = B_TRANSLATE("1 connection");
			else {
				left = B_TRANSLATE("%name% connections");
				left.ReplaceAll("%name%",
					BString() << (int32)fProfiles.size());
			}
			if (fTabs->Selection() == TAB_STATISTICS)
				right = B_TRANSLATE("The copy leaves out IPs and position");
			else if (fStatus.HasSession())
				right = B_TRANSLATE("Routes and DNS are checked every second");
			break;
	}
	fStatusLeft->SetText(left);
	fStatusRight->SetText(right);
}


void
MainWindow::_Note(const char* text)
{
	fStatistics->AddNote(text);
}


void
MainWindow::_CopyReport()
{
	BString report = fStatistics->Report();
	if (!be_clipboard->Lock())
		return;
	be_clipboard->Clear();
	BMessage* clip = be_clipboard->Data();
	if (clip != NULL) {
		clip->AddData("text/plain", B_MIME_TYPE, report.String(),
			report.Length());
		be_clipboard->Commit();
	}
	be_clipboard->Unlock();
	fStatusRight->SetText(B_TRANSLATE("Copied: you can paste it in the "
		"report"));
}


// #pragma mark - external IP and position


void
MainWindow::_AskLookup()
{
	if (fAskedLookup || !fGotStatus || fStatus.lookupDecided)
		return;
	fAskedLookup = true;
	BAlert* alert = new BAlert("lookup", B_TRANSLATE("Show your external IP "
		"and your position on the map?\n\nTo find them, Sotoportego asks "
		"ip-api.com, which then sees your address. It asks at start, and after "
		"every connection.\n\nWithout it everything else works. The list of "
		"servers comes from vpngate.net and the images of the map from "
		"openstreetmap.org either way.\n\nYou can change this in the View "
		"menu."), B_TRANSLATE("Show"), B_TRANSLATE("Don't show"), NULL,
		B_WIDTH_AS_USUAL, B_INFO_ALERT);
	alert->SetShortcut(1, B_ESCAPE);
	alert->Go(new BInvoker(new BMessage(kMsgLookupAnswer), this));
}


void
MainWindow::_AllowLookup(bool allow)
{
	BMessage set(kMsgSetLookupAllowed);
	set.AddMessenger(kFieldClient, BMessenger(this));
	set.AddBool(kFieldLookupAllowed, allow);
	fServer.SendMessage(&set);
}


// #pragma mark - connecting


void
MainWindow::_BeginConnectFlow()
{
	// A keyring lookup for an earlier click may still be out (most likely
	// Haiku is asking the user): don't queue another one behind it.
	if (!fServer.IsValid() || !fStatus.IsIdle() || fKeyringPending)
		return;
	const VPNProfile* selected = _SelectedProfile();
	if (selected == NULL) {
		show_alert(B_TRANSLATE("Add or select a connection first."));
		return;
	}

	// All the keys of WireGuard are in its config: there is nothing to ask.
	if (selected->fBackendType == VPN_BACKEND_WIREGUARD) {
		fLastUsedStoredCredentials = false;
		_SendConnectWith(NULL, NULL);
		return;
	}

	// Look up the saved secret off this thread -- the keystore can block on
	// Haiku's keyring-access prompt -- and carry on in _HandleKeyringResult.
	// Tailscale never uses a password: its only secret is the optional
	// pre-auth key (without one the daemon opens the browser login).
	fKeyringPending = true;
	fKeyringProfile = selected->fName;
	KeyringWorker::Load(fKeyring, selected->fName,
		selected->fBackendType == VPN_BACKEND_TAILSCALE
			? KeyringWorker::kAuthKey : KeyringWorker::kPassword,
		BMessenger(this), kMsgKeyringResult);

	// Only say we're waiting if it takes long enough to notice.
	delete fKeyringSlowRunner;
	BMessage slow(kMsgKeyringSlow);
	fKeyringSlowRunner = new BMessageRunner(BMessenger(this), &slow,
		400000, 1);
}


void
MainWindow::_HandleKeyringResult(BMessage* message)
{
	BString profile = message->GetString("profile", "");
	if (!fKeyringPending || fKeyringProfile != profile)
		return;
	fKeyringPending = false;
	fKeyringShown = false;
	delete fKeyringSlowRunner;
	fKeyringSlowRunner = NULL;
	_UpdateHeader();

	// The user may have picked another connection, or a session may have
	// started some other way (Deskbar, hey), while we waited.
	const VPNProfile* selected = _SelectedProfile();
	if (selected == NULL || selected->fName != profile || !fStatus.IsIdle()) {
		_Note(B_TRANSLATE("Not connecting: something else was chosen while "
			"waiting for the keyring"));
		return;
	}

	bool found = message->GetBool("found", false);
	const char* secret = message->GetString("secret", "");
	fLastUsedStoredCredentials = false;
	if (selected->fBackendType == VPN_BACKEND_TAILSCALE) {
		_SendConnectWith(NULL, NULL, found ? secret : NULL);
		return;
	}
	if (found) {
		fLastUsedStoredCredentials = true;
		_SendConnectWith(message->GetString("user", ""), secret);
		return;
	}

	// We can't know whether the server wants a password, and an empty answer
	// is quick to give.
	CredentialsWindow* prompt = new CredentialsWindow(this, BMessenger(this),
		kMsgCredentialsOK, kMsgCredentialsCancel, selected->fName,
		selected->fUsername);
	prompt->Show();
}


void
MainWindow::_SendConnectWith(const char* username, const char* password,
	const char* authKey)
{
	if (!fServer.IsValid())
		return;
	const VPNProfile* selected = _SelectedProfile();
	if (selected == NULL)
		return;

	// Snapshot which profile we're trying to authenticate against, so
	// the auth-failure path knows which keystore entry to clear.
	fLastConnectProfile = selected->fName;

	BMessage archive;
	selected->Archive(&archive);

	BMessage connect(kMsgConnect);
	connect.AddMessenger(kFieldClient, BMessenger(this));
	connect.AddMessage(kFieldProfile, &archive);
	if (username != NULL && username[0] != '\0')
		connect.AddString(kFieldUsername, username);
	if (password != NULL && password[0] != '\0')
		connect.AddString(kFieldPassword, password);
	// A Tailscale pre-auth key from the keystore travels with this one
	// message only; it is never written to the on-disk profile.
	if (authKey != NULL && *authKey != '\0')
		connect.AddString(kFieldAuthKey, authKey);
	fServer.SendMessage(&connect);
}


void
MainWindow::_SendDisconnect()
{
	if (!fServer.IsValid())
		return;

	BMessage disconnect(kMsgDisconnect);
	disconnect.AddMessenger(kFieldClient, BMessenger(this));
	fServer.SendMessage(&disconnect);
}


void
MainWindow::_MaybeOpenAuthURL(const char* detail)
{
	if (detail == NULL)
		return;
	// Extract the first https:// token from the status detail.
	const char* start = strstr(detail, "https://");
	if (start == NULL)
		return;
	const char* end = start;
	while (*end != '\0' && *end != ' ' && *end != '\t' && *end != '\n')
		end++;
	BString url(start, end - start);
	if (url.Length() == 0 || url == fLastAuthURL)
		return;	// already handled this login URL

	fLastAuthURL = url;
	_Note(B_TRANSLATE("Opening the sign-in page in your browser"));
	// Open the URL in the default web browser.
	open_url(url.String());
}


void
MainWindow::_UpdatePeers(const BMessage* status)
{
	// Snapshot the peer array from the status broadcast (empty for non-
	// Tailscale sessions) and push it to the peers window if it's open.
	fLastPeers.MakeEmpty();
	fLastPeers.what = kMsgPeersData;
	// Carry the self tailnet IP so the map can label its centre node.
	const char* selfIP = NULL;
	if (status->FindString(kFieldLocalIP, &selfIP) == B_OK && selfIP != NULL)
		fLastPeers.AddString(kFieldLocalIP, selfIP);
	BMessage peer;
	for (int32 i = 0; status->FindMessage(kFieldPeer, i, &peer) == B_OK; i++)
		fLastPeers.AddMessage(kFieldPeer, &peer);

	if (fPeersWindow.IsValid())
		fPeersWindow.SendMessage(&fLastPeers);
	if (fTopologyWindow.IsValid())
		fTopologyWindow.SendMessage(&fLastPeers);
}


// #pragma mark - the list of connections


void
MainWindow::_ApplyProfileList(const BMessage* message)
{
	fProfiles.clear();
	BMessage archive;
	for (int32 i = 0; message->FindMessage(kFieldProfile, i, &archive) == B_OK;
			i++) {
		VPNProfile profile;
		profile.Unarchive(archive);
		fProfiles.push_back(profile);
	}
	_RefreshProfileList();
	_RefreshLaunchMenu();
	_UpdateAll();
}


void
MainWindow::_RefreshProfileList()
{
	fFillingList = true;
	fList->Clear();
	BRow* chosen = NULL;
	for (size_t i = 0; i < fProfiles.size(); i++) {
		ConnectionRow* row = new ConnectionRow(fProfiles[i]);
		fList->AddRow(row);
		if (chosen == NULL || fProfiles[i].fName == fSelectedName)
			chosen = row;
	}
	if (chosen != NULL) {
		fSelectedName = static_cast<ConnectionRow*>(chosen)->Name();
		fList->AddToSelection(chosen);
		fList->SetFocusRow(chosen, true);
		fList->ScrollTo(chosen);
	} else
		fSelectedName = "";
	fFillingList = false;
}


void
MainWindow::_RefreshLaunchMenu()
{
	while (fAtLaunchMenu->CountItems() > 0)
		delete fAtLaunchMenu->RemoveItem((int32)0);
	BMessage* none = new BMessage(kMsgAtLaunch);
	none->AddString("profile", "");
	BMenuItem* marked = new BMenuItem(B_TRANSLATE_COMMENT("None",
		"no connection at launch"), none);
	fAtLaunchMenu->AddItem(marked);
	fAtLaunchMenu->AddSeparatorItem();
	for (size_t i = 0; i < fProfiles.size(); i++) {
		BMessage* pick = new BMessage(kMsgAtLaunch);
		pick->AddString("profile", fProfiles[i].fName);
		BMenuItem* item = new BMenuItem(fProfiles[i].fName, pick);
		fAtLaunchMenu->AddItem(item);
		if (fProfiles[i].fName == fAutoConnectProfile)
			marked = item;
	}
	fAtLaunchMenu->SetTargetForItems(this);
	marked->SetMarked(true);
}


void
MainWindow::_ShowAddMenu()
{
	BPopUpMenu* menu = new BPopUpMenu("add", false, false);
	menu->AddItem(new BMenuItem(B_TRANSLATE("From a file (.ovpn or .conf)"
		B_UTF8_ELLIPSIS), new BMessage(kMsgImport)));
	menu->AddItem(new BMenuItem(B_TRANSLATE("Tailscale network"
		B_UTF8_ELLIPSIS), new BMessage(kMsgAddTailscale)));
	BMessage* servers = new BMessage(kMsgShowTab);
	servers->AddInt32("tab", TAB_SERVERS);
	menu->AddItem(new BMenuItem(B_TRANSLATE("Public server from the map"),
		servers));
	menu->SetTargetForItems(this);
	menu->SetAsyncAutoDestruct(true);
	BView* button = FindView("add");
	menu->Go(button->ConvertToScreen(button->Bounds().LeftBottom()), true,
		true, true);
}


void
MainWindow::_OpenImportPanel()
{
	if (fImportPanel == NULL) {
		BMessenger target(this);
		BMessage refsMessage(kMsgImportRefs);
		fImportPanel = new BFilePanel(B_OPEN_PANEL, &target, NULL,
			B_FILE_NODE, true, &refsMessage);
		fImportPanel->Window()->SetTitle(
			B_TRANSLATE("Import OpenVPN or WireGuard files"));
	}
	fImportPanel->Show();
}


void
MainWindow::_SaveProfile(const VPNProfile& profile, const char* oldName)
{
	BMessage archive;
	profile.Archive(&archive);
	BMessage save(kMsgSaveProfile);
	save.AddMessenger(kFieldClient, BMessenger(this));
	save.AddMessage(kFieldProfile, &archive);
	if (oldName != NULL)
		save.AddString(kFieldProfileOldName, oldName);
	fServer.SendMessage(&save);
	// The daemon answers with the new list.
	fSelectedName = profile.fName;
}


// A secret belongs to the server it was given for.
void
MainWindow::_ForgetIfMoved(const BString& name, const VPNProfile& next)
{
	for (size_t i = 0; i < fProfiles.size(); i++) {
		const VPNProfile& old = fProfiles[i];
		if (old.fName == name && (old.fServer != next.fServer
				|| old.fPort != next.fPort
				|| old.fBackendType != next.fBackendType)) {
			KeyringWorker::Forget(fKeyring, name, KeyringWorker::kPassword);
			KeyringWorker::Forget(fKeyring, name, KeyringWorker::kAuthKey);
		}
	}
}


bool
MainWindow::_MayReplace(const BString& name)
{
	for (size_t i = 0; i < fProfiles.size(); i++) {
		if (fProfiles[i].fName == name) {
			return confirm(named(B_TRANSLATE("There is a connection named "
				"\"%name%\" already.\n\nReplace it?"), name),
				B_TRANSLATE("Replace"));
		}
	}
	return true;
}


void
MainWindow::_ImportFile(const entry_ref& ref)
{
	if (!fServer.IsValid())
		return;
	BPath path(&ref);
	if (path.InitCheck() != B_OK)
		return;

	// A complete WireGuard .conf ([Interface] key + a [Peer] with an Endpoint)
	// is imported as WireGuard, anything else as an OpenVPN .ovpn. The daemon
	// parses the file again to connect; here we only fill in what we show.
	VPNProfile profile;
	WireGuardConfig wireGuard;
	if (WireGuardConfigParser::ParseFile(path.Path(), wireGuard)
			&& wireGuard.IsComplete()) {
		profile.fBackendType = VPN_BACKEND_WIREGUARD;
		profile.fServer = wireGuard.peer.endpointHost;
		profile.fPort = wireGuard.peer.endpointPort;
		profile.fProtocol = "udp";
		profile.fConfigPath = path.Path();
		profile.fName = path.Leaf();
		if (profile.fName.EndsWith(".conf"))
			profile.fName.RemoveLast(".conf");
	} else {
		profile.fBackendType = VPN_BACKEND_OPENVPN;
		if (!OpenVPNConfigParser::ParseFile(path.Path(), profile)) {
			show_alert(named(B_TRANSLATE("Could not read \"%name%\"."),
				path.Leaf()), B_STOP_ALERT);
			return;
		}
		if (profile.fServer.Length() == 0) {
			show_alert(named(B_TRANSLATE("\"%name%\" is not an OpenVPN or "
				"WireGuard file: it names no server."), path.Leaf()),
				B_STOP_ALERT);
			return;
		}
	}
	// Older profiles take everything; new ones do what their file asks for.
	profile.fRouting = PROFILE_ROUTING_PROFILE;

	if (_MayReplace(profile.fName)) {
		_ForgetIfMoved(profile.fName, profile);
		_SaveProfile(profile, NULL);
	}
}


void
MainWindow::_CreateTailscaleProfile(const char* name, const char* controlURL,
	const char* authKey)
{
	if (!fServer.IsValid() || !_MayReplace(name))
		return;

	VPNProfile profile;
	profile.fBackendType = VPN_BACKEND_TAILSCALE;
	profile.fName = name;
	// The control server: Tailscale's own, or a Headscale URL.
	profile.fServer = *controlURL != '\0' ? controlURL
		: "controlplane.tailscale.com";
	profile.fPort = 443;
	profile.fProtocol = "";
	profile.fConfigPath = "";

	// The pre-auth key is a secret: it goes into the keystore, never into the
	// profile on disk. An empty one clears what a replaced profile left.
	if (*authKey != '\0') {
		KeyringWorker::Save(fKeyring, name, KeyringWorker::kAuthKey, "",
			authKey);
	} else
		KeyringWorker::Forget(fKeyring, name, KeyringWorker::kAuthKey);
	_SaveProfile(profile, NULL);
}


void
MainWindow::_EditProfile()
{
	const VPNProfile* selected = _SelectedProfile();
	if (selected == NULL)
		return;
	std::vector<BString> others;
	for (size_t i = 0; i < fProfiles.size(); i++) {
		if (fProfiles[i].fName != selected->fName)
			others.push_back(fProfiles[i].fName);
	}
	bool all;
	BString asks = what_profile_asks(*selected, all);
	(new ProfileWindow(this, BMessenger(this), *selected,
		selected->fName == fAutoConnectProfile, asks, all, others))->Show();
}


void
MainWindow::_ApplyEdit(const BMessage* message)
{
	BMessage archive;
	if (message->FindMessage(kFieldProfile, &archive) != B_OK)
		return;
	VPNProfile profile;
	profile.Unarchive(archive);
	BString oldName = message->GetString(kFieldProfileOldName, "");
	if (!fServer.IsValid()) {
		show_alert(B_TRANSLATE("The changes were not saved: the Sotoportego "
			"service has stopped."), B_STOP_ALERT);
		return;
	}

	_ForgetIfMoved(oldName, profile);
	if (message->GetBool(kFieldForgetPassword, false)) {
		KeyringWorker::Forget(fKeyring, oldName, KeyringWorker::kPassword);
	}
	if (oldName != profile.fName)
		KeyringWorker::Rename(fKeyring, oldName, profile.fName);
	if (message->GetBool(kFieldAtLaunch, false))
		fAutoConnectProfile = profile.fName;
	else if (fAutoConnectProfile == oldName)
		fAutoConnectProfile = "";
	_SaveSettings();
	_SaveProfile(profile, oldName);

	// The name and what to do after a drop count at once.
	const VPNProfile& live = fStatus.profile;
	if (!fStatus.IsIdle() && live.fName == oldName
			&& (live.fRouting != profile.fRouting || live.fDns != profile.fDns
				|| live.fServer != profile.fServer
				|| live.fUsername != profile.fUsername)) {
		show_alert(B_TRANSLATE("The changes are used from the next time you "
			"connect."));
	}
}


void
MainWindow::_DeleteSelectedProfile()
{
	const VPNProfile* selected = _SelectedProfile();
	if (!fServer.IsValid() || selected == NULL)
		return;
	if (!confirm(named(B_TRANSLATE("Remove the connection \"%name%\"?"),
			selected->fName), B_TRANSLATE("Remove"))) {
		return;
	}

	BMessage remove(kMsgDeleteProfile);
	remove.AddMessenger(kFieldClient, BMessenger(this));
	remove.AddString(kFieldProfileName, selected->fName);
	fServer.SendMessage(&remove);

	// What is saved for it would come back with a new one of the same name.
	KeyringWorker::Forget(fKeyring, selected->fName, KeyringWorker::kPassword);
	KeyringWorker::Forget(fKeyring, selected->fName, KeyringWorker::kAuthKey);
	if (fAutoConnectProfile == selected->fName) {
		fAutoConnectProfile = "";
		_SaveSettings();
	}
	fSelectedName = "";
}


void
MainWindow::_ForgetSelectedPassword()
{
	const VPNProfile* selected = _SelectedProfile();
	if (selected == NULL) {
		show_alert(B_TRANSLATE("Add or select a connection first."));
		return;
	}
	if (confirm(named(B_TRANSLATE("Forget the saved password of \"%name%\"?"
			"\n\nYou will be asked for it the next time you connect."),
			selected->fName), B_TRANSLATE("Forget"))) {
		KeyringWorker::Forget(fKeyring, selected->fName,
			KeyringWorker::kPassword);
	}
}


const VPNProfile*
MainWindow::_SelectedProfile() const
{
	if (fSelectedName.Length() == 0)
		return NULL;
	for (size_t i = 0; i < fProfiles.size(); i++) {
		if (fProfiles[i].fName == fSelectedName)
			return &fProfiles[i];
	}
	return NULL;
}


// #pragma mark - Deskbar, settings, launch


void
MainWindow::_ToggleDeskbarIcon()
{
	if (DeskbarIcon::IsInDeskbar()) {
		DeskbarIcon::RemoveFromDeskbar();
		return;
	}
	status_t result = DeskbarIcon::AddToDeskbar();
	if (result != B_OK) {
		show_alert(named(B_TRANSLATE("Could not add the icon to the Deskbar: "
			"%name%"), strerror(result)), B_STOP_ALERT);
	}
}


static status_t
gui_settings_path(BPath* path, bool createDir)
{
	status_t result = find_directory(B_USER_SETTINGS_DIRECTORY, path);
	if (result != B_OK)
		return result;
	result = path->Append("Sotoportego");
	if (result != B_OK)
		return result;
	if (createDir) {
		result = create_directory(path->Path(), 0755);
		if (result != B_OK)
			return result;
	}
	return path->Append(kGuiSettingsFile);
}


BRect
MainWindow::_LoadSettings()
{
	BRect frame;
	BPath path;
	BMessage settings;
	if (gui_settings_path(&path, false) != B_OK)
		return frame;
	BFile file(path.Path(), B_READ_ONLY);
	if (file.InitCheck() != B_OK || settings.Unflatten(&file) != B_OK)
		return frame;
	fAutoConnectProfile = settings.GetString(kFieldAutoConnect, "");
	settings.FindRect(kFieldFrame, &frame);
	return frame;
}


void
MainWindow::_SaveSettings() const
{
	BPath path;
	if (gui_settings_path(&path, true) != B_OK)
		return;
	BMessage settings;
	if (fAutoConnectProfile.Length() > 0)
		settings.AddString(kFieldAutoConnect, fAutoConnectProfile);
	settings.AddRect(kFieldFrame, Frame());
	BFile file(path.Path(), B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
	if (file.InitCheck() == B_OK)
		settings.Flatten(&file);
}


void
MainWindow::_MaybeAutoConnect()
{
	// Wait until we know both which profiles exist and whether the daemon
	// already has a session (the window may be reopened while connected).
	if (!fAutoConnectPending || !fGotProfiles || !fGotStatus)
		return;
	if (!fStatus.IsIdle()) {
		_StopAutoConnect();
		return;
	}

	// At login the network often isn't there yet, and a laptop may get one
	// much later.
	if (!RouteTable::HasDefault()) {
		if (fAutoConnectTimer == NULL) {
			BMessage tick(kMsgAutoConnectTick);
			fAutoConnectTimer = new BMessageRunner(BMessenger(this), &tick,
				2000000);
			_UpdateHeader();
			_Note(B_TRANSLATE("Waiting for a network to connect at launch"));
		}
		return;
	}
	_StopAutoConnect();
	_UpdateHeader();

	bool found = false;
	for (size_t i = 0; i < fProfiles.size(); i++)
		found = found || fProfiles[i].fName == fAutoConnectProfile;
	if (!found) {
		_Note(named(B_TRANSLATE("\"%name%\", the connection to start at "
			"launch, no longer exists"), fAutoConnectProfile));
		return;
	}

	// Select it, so that the usual way to connect (saved password, question,
	// Tailscale key) runs as if the user had pressed Connect.
	fSelectedName = fAutoConnectProfile;
	_RefreshProfileList();
	_UpdateAll();
	_Note(named(B_TRANSLATE("Connecting at launch: %name%"),
		fAutoConnectProfile));
	_BeginConnectFlow();
}


void
MainWindow::_StopAutoConnect()
{
	fAutoConnectPending = false;
	delete fAutoConnectTimer;
	fAutoConnectTimer = NULL;
}


bool
MainWindow::_LaunchAtLoginPath(BPath* path) const
{
	if (find_directory(B_USER_SETTINGS_DIRECTORY, path) != B_OK)
		return false;
	return path->Append("boot/launch") == B_OK;
}


bool
MainWindow::_LaunchesAtLogin() const
{
	BPath path;
	if (!_LaunchAtLoginPath(&path) || path.Append(kLaunchLinkName) != B_OK)
		return false;
	BEntry entry(path.Path());
	return entry.Exists();
}


void
MainWindow::_ToggleLaunchAtLogin()
{
	BPath dir;
	if (!_LaunchAtLoginPath(&dir))
		return;
	BPath link(dir);
	link.Append(kLaunchLinkName);

	BEntry entry(link.Path());
	if (entry.Exists()) {
		// Only remove what we created: a symlink under our name.
		if (entry.IsSymLink())
			entry.Remove();
		else {
			show_alert(named(B_TRANSLATE("%name% was not made by Sotoportego, "
				"so it stays."), link.Path()), B_WARNING_ALERT);
		}
		return;
	}

	app_info info;
	BPath appPath;
	if (be_app->GetAppInfo(&info) != B_OK
			|| appPath.SetTo(&info.ref) != B_OK) {
		return;
	}
	create_directory(dir.Path(), 0755);
	BDirectory launchDir(dir.Path());
	status_t result = launchDir.InitCheck();
	if (result == B_OK)
		result = launchDir.CreateSymLink(kLaunchLinkName, appPath.Path(), NULL);
	if (result != B_OK) {
		show_alert(named(B_TRANSLATE("Could not make Sotoportego start at "
			"login: %name%"), strerror(result)), B_STOP_ALERT);
	}
}
