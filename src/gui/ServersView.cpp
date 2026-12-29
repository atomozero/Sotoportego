/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "ServersView.h"

#include <ctype.h>
#include <algorithm>

#include <Button.h>
#include <Catalog.h>
#include <ColumnListView.h>
#include <Country.h>
#include <LayoutBuilder.h>
#include <MenuField.h>
#include <MenuItem.h>
#include <PopUpMenu.h>
#include <StringView.h>
#include <Window.h>

#include "KeyringWorker.h"
#include "VPNProtocol.h"
#include "Widgets.h"


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Servers"


static const uint32 kMsgConnectPicked		= 'mwCo';
static const uint32 kMsgRefresh				= 'mwRf';
static const uint32 kMsgSaveAsProfile		= 'mwSv';
static const uint32 kMsgCountryFilter		= 'mwFc';	// "country"
static const uint32 kMsgProtocolFilter		= 'mwFp';	// "protocol"
static const uint32 kMsgRowSelected			= 'mwCR';

// vpngate.net's documented public credentials for every server.
static const char* const kVPNGateUser		= "vpn";
static const char* const kVPNGatePassword	= "vpn";

static const float kPanelWidth				= 270;


// The name in the user's language, as far as the system knows it.
static BString
country_name(const BString& code, const BString& fallback)
{
	BString name;
	if (code.Length() == 2 && BCountry(code).GetName(name) == B_OK
			&& name.Length() > 0) {
		return name;
	}
	return fallback.Length() > 0 ? fallback : code;
}


static bool
is_better(const ServerPin* a, const ServerPin* b)
{
	if (a->score != b->score)
		return a->score > b->score;
	return a->pingMs < b->pingMs;
}


ServersView::ServersView(const BMessenger& keyring)
	:
	BView("servers", B_WILL_DRAW),
	fServer(),
	fKeyring(keyring),
	fRequested(false),
	fBusy(false),
	fFilling(false)
{
	SetViewUIColor(B_PANEL_BACKGROUND_COLOR);

	fMap = new MapView("worldMap");
	fMap->SetExplicitMinSize(BSize(300, 200));

	fCountryMenu = new BPopUpMenu("country");
	BMessage* all = new BMessage(kMsgCountryFilter);
	all->AddString("country", "");
	fCountryMenu->AddItem(new BMenuItem(B_TRANSLATE("All"), all));
	fCountryMenu->ItemAt(0)->SetMarked(true);

	fProtocolMenu = new BPopUpMenu("protocol");
	const char* const protocols[][2] = {
		{ B_TRANSLATE_COMMENT("Any", "protocol"), "" },
		{ "TCP", "tcp" }, { "UDP", "udp" }
	};
	for (int32 i = 0; i < 3; i++) {
		BMessage* pick = new BMessage(kMsgProtocolFilter);
		pick->AddString("protocol", protocols[i][1]);
		fProtocolMenu->AddItem(new BMenuItem(protocols[i][0], pick));
	}
	fProtocolMenu->ItemAt(0)->SetMarked(true);

	fListTitle = new BStringView("listTitle", B_TRANSLATE("The best servers"));
	fListTitle->SetFont(be_bold_font);

	fList = new BColumnListView("servers", 0, B_FANCY_BORDER, false);
	fList->AddColumn(text_column(B_TRANSLATE("Server"), 118), 0);
	fList->AddColumn(new BadgeColumn(B_TRANSLATE("Response"), 74, 40, 200), 1);
	fList->AddColumn(text_column(B_TRANSLATE("Users"), 50, B_ALIGN_RIGHT), 2);
	fList->SetSortingEnabled(false);
	fList->SetSelectionMessage(new BMessage(kMsgRowSelected));
	fList->SetInvocationMessage(new BMessage(kMsgConnectPicked));
	fList->SetExplicitMinSize(BSize(kPanelWidth, 80));
	fList->SetExplicitMaxSize(BSize(kPanelWidth, B_SIZE_UNLIMITED));

	fLogPolicy = new BStringView("logPolicy", "");
	BFont small = small_font();
	fLogPolicy->SetFont(&small);
	fLogPolicy->SetExplicitMinSize(BSize(60, B_SIZE_UNSET));
	fLogPolicy->SetExplicitMaxSize(BSize(kPanelWidth, B_SIZE_UNSET));

	NoteView* warning = new NoteView("warning", B_TRANSLATE("VPN Gate servers "
		"are run by volunteers. They can see the traffic that isn't encrypted, "
		"and usually keep logs for 2 weeks."), TONE_WARNING, kPanelWidth);

	fSaveButton = new BButton("save", B_TRANSLATE("Save"),
		new BMessage(kMsgSaveAsProfile));
	fSaveButton->SetToolTip(B_TRANSLATE("Adds the server to your connections"));
	fConnectButton = new BButton("connect", B_TRANSLATE("Connect to this one"),
		new BMessage(kMsgConnectPicked));

	BLayoutBuilder::Group<>(this, B_VERTICAL, B_USE_SMALL_SPACING)
		.SetInsets(B_USE_DEFAULT_SPACING)
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.Add(new BMenuField("countryFilter", B_TRANSLATE("Country:"),
				fCountryMenu))
			.Add(new BMenuField("protocolFilter", B_TRANSLATE("Protocol:"),
				fProtocolMenu))
			.AddGlue()
			.Add(new BButton("refresh", B_TRANSLATE("Refresh list"),
				new BMessage(kMsgRefresh)))
		.End()
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.Add(fMap, 1.0f)
			.AddGroup(B_VERTICAL, B_USE_SMALL_SPACING, 0.0f)
				.Add(fListTitle)
				.Add(fList)
				.Add(fLogPolicy)
				.Add(warning)
				.AddGroup(B_HORIZONTAL, B_USE_SMALL_SPACING)
					.AddGlue()
					.Add(fSaveButton)
					.Add(fConnectButton)
				.End()
			.End()
		.End();
	_UpdateButtons();
}


void
ServersView::AttachedToWindow()
{
	BView::AttachedToWindow();
	fCountryMenu->SetTargetForItems(this);
	fProtocolMenu->SetTargetForItems(this);
	fList->SetTarget(this);
	fSaveButton->SetTarget(this);
	fConnectButton->SetTarget(this);
	if (BButton* refresh = dynamic_cast<BButton*>(FindView("refresh")))
		refresh->SetTarget(this);
}


void
ServersView::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgServerSelected:
			_Pick(message->GetString(kFieldHost, ""), false);
			break;
		case kMsgClusterSelected:
			_ShowCluster(message);
			break;

		case kMsgRowSelected:
		{
			if (fFilling)
				break;
			BRow* row = fList->CurrentSelection();
			if (row != NULL) {
				_Pick(static_cast<BStringField*>(row->GetField(0))->String(),
					true);
			}
			break;
		}

		case kMsgZoomIn:
		case kMsgZoomOut:
		case kMsgZoomFit:
		case kMsgToggleTiles:
			fMap->MessageReceived(message);
			break;

		case kMsgRefresh:
			_RequestCatalogue(true);
			break;
		case kMsgVPNGateList:
			_ApplyCatalogue(message);
			break;
		case kMsgConnectPicked:
			_Connect();
			break;
		case kMsgSaveAsProfile:
			_Save();
			break;

		case kMsgCountryFilter:
			fCountryFilter = message->GetString("country", "");
			fPicked = "";
			_ApplyFilters();
			break;
		case kMsgProtocolFilter:
			fProtocolFilter = message->GetString("protocol", "");
			_ApplyFilters();
			break;

		default:
			BView::MessageReceived(message);
			break;
	}
}


void
ServersView::SetServer(const BMessenger& server)
{
	fServer = server;
}


void
ServersView::Opened()
{
	if (!fRequested)
		_RequestCatalogue(false);
}


void
ServersView::SetStatus(const SessionStatus& status, const BMessage& message)
{
	float latitude;
	float longitude;
	if (status.lookupAllowed
			&& message.FindFloat(kFieldHomeLat, &latitude) == B_OK
			&& message.FindFloat(kFieldHomeLon, &longitude) == B_OK) {
		fMap->SetSelfPosition(latitude, longitude,
			status.homeCountry.Length() > 0
				? status.homeCountry.String() : B_TRANSLATE("You are here"));
	} else if (!status.lookupAllowed)
		fMap->ClearSelf();

	fBusy = !status.IsIdle();
	fMap->SetActiveHost(fBusy ? message.GetString(kFieldConnectedHost, "")
		: "");
	_UpdateButtons();
}


void
ServersView::_SetStatusText(const char* text)
{
	fStatusText = text;
	if (Window() != NULL)
		Window()->PostMessage(kMsgServersStatus);
}


void
ServersView::_RequestCatalogue(bool force)
{
	if (!fServer.IsValid()) {
		_SetStatusText(B_TRANSLATE("The Sotoportego daemon doesn't answer"));
		return;
	}
	fRequested = true;
	BMessage request(kMsgRequestVPNGate);
	request.AddMessenger(kFieldClient, BMessenger(Window()));
	if (force)
		request.AddBool("force", true);
	fServer.SendMessage(&request);
	_SetStatusText(B_TRANSLATE("Getting the list of servers from "
		"vpngate.net" B_UTF8_ELLIPSIS));
}


void
ServersView::_ApplyCatalogue(const BMessage* message)
{
	const char* error = message->GetString(kFieldError, "");
	if (*error != '\0' && !message->HasMessage(kFieldVPNGateServer)) {
		BString text(B_TRANSLATE("Could not get the list of servers: "
			"%error%"));
		text.ReplaceAll("%error%", error);
		_SetStatusText(text);
		fRequested = false;
		return;
	}

	fCatalogue.clear();
	fOvpnByHost.clear();
	BMessage entry;
	for (int32 i = 0; message->FindMessage(kFieldVPNGateServer, i, &entry)
			== B_OK; i++) {
		ServerPin pin;
		pin.host = entry.GetString(kFieldVPNGateHost, "");
		if (pin.host.Length() == 0)
			continue;
		pin.countryShort = entry.GetString(kFieldVPNGateCountryShort, "");
		// vpngate writes some names as "Croatia (LOCAL Name: Hrvatska)".
		BString name = entry.GetString(kFieldVPNGateCountryLong, "");
		int32 local = name.FindFirst(" (LOCAL Name:");
		if (local > 0)
			name.SetTo(name, local);
		pin.countryLong = country_name(pin.countryShort, name);
		pin.logPolicy = entry.GetString(kFieldVPNGateLogPolicy, "");
		pin.protocol = entry.GetString(kFieldVPNGateProtocol, "");
		pin.latitude = entry.GetFloat(kFieldVPNGateLatitude, 0);
		pin.longitude = entry.GetFloat(kFieldVPNGateLongitude, 0);
		pin.score = entry.GetInt32(kFieldVPNGateScore, 0);
		pin.pingMs = entry.GetInt32(kFieldVPNGatePing, 0);
		pin.speedMbps = entry.GetInt32(kFieldVPNGateSpeedMbps, 0);
		pin.sessions = entry.GetInt32(kFieldVPNGateSessions, 0);
		const char* ovpn = entry.GetString(kFieldVPNGateConfigBase64, "");
		if (*ovpn == '\0')
			continue;
		fOvpnByHost[pin.host] = ovpn;
		fCatalogue.push_back(pin);
	}

	_RebuildCountryMenu();
	_ApplyFilters();
	// Through the looper: from the daemon's cache the list can arrive before
	// the map has its size.
	Window()->PostMessage(kMsgZoomFit, fMap);
}


void
ServersView::_RebuildCountryMenu()
{
	std::map<BString, std::pair<BString, int32> > countries;	// by name
	for (size_t i = 0; i < fCatalogue.size(); i++) {
		const ServerPin& pin = fCatalogue[i];
		if (pin.countryShort.Length() == 0)
			continue;
		std::pair<BString, int32>& entry = countries[pin.countryLong];
		entry.first = pin.countryShort;
		entry.second++;
	}

	while (fCountryMenu->CountItems() > 1)
		delete fCountryMenu->RemoveItem(1);
	fCountryMenu->AddSeparatorItem();
	bool found = false;
	for (std::map<BString, std::pair<BString, int32> >::const_iterator it
			= countries.begin(); it != countries.end(); ++it) {
		BString label(it->first);
		label << " (" << it->second.second << ")";
		BMessage* pick = new BMessage(kMsgCountryFilter);
		pick->AddString("country", it->second.first);
		BMenuItem* item = new BMenuItem(label, pick);
		fCountryMenu->AddItem(item);
		if (it->second.first == fCountryFilter) {
			item->SetMarked(true);
			found = true;
		}
	}
	if (!found) {
		fCountryFilter = "";
		fCountryMenu->ItemAt(0)->SetMarked(true);
	}
	fCountryMenu->SetTargetForItems(this);
}


bool
ServersView::_PassesFilters(const ServerPin& pin) const
{
	return (fCountryFilter.Length() == 0 || pin.countryShort == fCountryFilter)
		&& (fProtocolFilter.Length() == 0 || pin.protocol == fProtocolFilter);
}


void
ServersView::_ApplyFilters()
{
	fMap->ClearServers();
	int32 shown = 0;
	std::map<BString, bool> countries;
	for (size_t i = 0; i < fCatalogue.size(); i++) {
		if (!_PassesFilters(fCatalogue[i]))
			continue;
		fMap->AddServer(fCatalogue[i]);
		countries[fCatalogue[i].countryShort] = true;
		shown++;
	}
	_ShowCountry(fCountryFilter, fPicked);

	BString text(B_TRANSLATE("%servers% servers in %countries% countries"));
	text.ReplaceAll("%servers%", BString() << shown);
	text.ReplaceAll("%countries%", BString() << (int32)countries.size());
	_SetStatusText(text);
}


void
ServersView::_ShowCountry(const BString& country, const BString& selected)
{
	std::vector<const ServerPin*> pins;
	BString title(B_TRANSLATE("The best servers"));
	for (size_t i = 0; i < fCatalogue.size(); i++) {
		const ServerPin& pin = fCatalogue[i];
		if (!_PassesFilters(pin)
				|| (country.Length() > 0 && pin.countryShort != country)) {
			continue;
		}
		pins.push_back(&pin);
		if (country.Length() > 0) {
			title = B_TRANSLATE("%country%, the best servers");
			title.ReplaceAll("%country%", pin.countryLong);
		}
	}
	_ShowList(title, pins, selected);
}


void
ServersView::_ShowCluster(const BMessage* message)
{
	std::vector<const ServerPin*> pins;
	const char* host;
	for (int32 i = 0; message->FindString(kClusterHost, i, &host) == B_OK;
			i++) {
		const ServerPin* pin = _Find(host);
		if (pin != NULL)
			pins.push_back(pin);
	}
	if (!pins.empty())
		_ShowList(B_TRANSLATE("Servers in this place"), pins, "");
}


void
ServersView::_ShowList(const char* title, std::vector<const ServerPin*>& pins,
	const BString& selected)
{
	std::sort(pins.begin(), pins.end(), is_better);
	fListTitle->SetText(title);
	fFilling = true;
	fList->Clear();
	BRow* chosen = NULL;
	for (size_t i = 0; i < pins.size(); i++) {
		const ServerPin& pin = *pins[i];
		BRow* row = new BRow();
		row->SetField(new BStringField(pin.host), 0);
		BString ping("\xe2\x80\x94");
		Tone tone = TONE_NEUTRAL;
		if (pin.pingMs > 0) {
			ping = "";
			ping << pin.pingMs << " ms";
			tone = pin.pingMs < 50 ? TONE_GOOD
				: pin.pingMs < 150 ? TONE_WARNING : TONE_BAD;
		}
		row->SetField(new BadgeField(ping, tone), 1);
		row->SetField(new BStringField(BString() << pin.sessions), 2);
		fList->AddRow(row);
		if (pin.host == selected || (i == 0 && chosen == NULL))
			chosen = row;
	}
	if (chosen != NULL) {
		fList->AddToSelection(chosen);
		fList->ScrollTo(chosen);
	}
	fFilling = false;
	_Pick(chosen != NULL
		? static_cast<BStringField*>(chosen->GetField(0))->String() : "", true);
}


const ServerPin*
ServersView::_Find(const BString& host) const
{
	for (size_t i = 0; i < fCatalogue.size(); i++) {
		if (fCatalogue[i].host == host)
			return &fCatalogue[i];
	}
	return NULL;
}


void
ServersView::_Pick(const BString& host, bool fromList)
{
	fPicked = host;
	const ServerPin* pin = _Find(host);
	if (!fromList) {
		if (pin != NULL)
			_ShowCountry(pin->countryShort, host);
		return;
	}
	if (pin != NULL)
		fMap->SetSelectedHost(host);
	BString policy;
	if (pin != NULL && pin->logPolicy.Length() > 0) {
		policy = B_TRANSLATE("Logs kept: %policy%");
		// The list says "2weeks".
		BString kept(pin->logPolicy);
		for (int32 i = 1; i < kept.Length(); i++) {
			if (isdigit(kept[i - 1]) && isalpha(kept[i]))
				kept.Insert(" ", i);
		}
		policy.ReplaceAll("%policy%", kept);
	}
	fLogPolicy->SetText(policy);
	_UpdateButtons();
}


void
ServersView::_UpdateButtons()
{
	bool picked = fPicked.Length() > 0;
	fSaveButton->SetEnabled(picked);
	fConnectButton->SetEnabled(picked && !fBusy);
	fConnectButton->SetToolTip(fBusy
		? B_TRANSLATE("End the current connection first") : NULL);
}


void
ServersView::_Connect()
{
	const ServerPin* pin = _Find(fPicked);
	if (pin == NULL || fBusy || !fServer.IsValid())
		return;
	BMessage connect(kMsgConnectVPNGate);
	connect.AddMessenger(kFieldClient, BMessenger(Window()));
	connect.AddString(kFieldVPNGateHost, pin->host);
	connect.AddString(kFieldVPNGateCountryLong, pin->countryLong);
	connect.AddString(kFieldVPNGateConfigBase64, fOvpnByHost[pin->host]);
	connect.AddString(kFieldUsername, kVPNGateUser);
	connect.AddString(kFieldPassword, kVPNGatePassword);
	fServer.SendMessage(&connect);
}


void
ServersView::_Save()
{
	const ServerPin* pin = _Find(fPicked);
	if (pin == NULL || !fServer.IsValid())
		return;

	// "VPN Gate Japan public-vpn-227 (TCP)": unique per host, so that another
	// server doesn't replace this one.
	BString name("VPN Gate ");
	if (pin->countryLong.Length() > 0)
		name << pin->countryLong << " ";
	name << pin->host;
	if (pin->protocol.Length() > 0) {
		BString protocol(pin->protocol);
		name << " (" << protocol.ToUpper() << ")";
	}

	BMessage save(kMsgSaveVPNGate);
	save.AddString(kFieldProfileName, name);
	save.AddString(kFieldVPNGateHost, pin->host);
	save.AddString(kFieldVPNGateCountryLong, pin->countryLong);
	save.AddString(kFieldVPNGateConfigBase64, fOvpnByHost[pin->host]);
	fServer.SendMessage(&save);

	// Like any saved password, so that connecting it later doesn't ask.
	KeyringWorker::Save(fKeyring, name, KeyringWorker::kPassword,
		kVPNGateUser, kVPNGatePassword);

	BString text(B_TRANSLATE("Saved as \"%name%\""));
	text.ReplaceAll("%name%", name);
	_SetStatusText(text);
}
