/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "StatisticsView.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <time.h>

#include <AppFileInfo.h>
#include <Application.h>
#include <Button.h>
#include <Catalog.h>
#include <ColumnListView.h>
#include <DateFormat.h>
#include <File.h>
#include <LayoutBuilder.h>
#include <Roster.h>
#include <StringView.h>
#include <TimeFormat.h>

#include "VPNProtocol.h"
#include "Widgets.h"


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Statistics"


static const size_t kMaxEvents = 500;

// By VPNEvent; %text% is what the daemon says about it.
static const char* const kEventTexts[] = {
	B_TRANSLATE_MARK("Connecting to %text%"),
	B_TRANSLATE_MARK("Signing in"),
	B_TRANSLATE_MARK("Connected to %text%"),
	B_TRANSLATE_MARK("Names are looked up through the VPN: %text%"),
	B_TRANSLATE_MARK("Names are looked up outside the VPN: %text%"),
	B_TRANSLATE_MARK("Removed the route of %text% that had come back"),
	B_TRANSLATE_MARK("Network changed, now using %text%"),
	B_TRANSLATE_MARK("Connection lost"),
	B_TRANSLATE_MARK("Connecting again, attempt %text%"),
	B_TRANSLATE_MARK("Waiting for a network"),
	B_TRANSLATE_MARK("Disconnected"),
	B_TRANSLATE_MARK("Error: %text%")
};
static const int32 kEventCount = sizeof(kEventTexts) / sizeof(kEventTexts[0]);


static BString
event_text(int32 type, const BString& text, bool translate)
{
	if (type < 0 || type >= kEventCount)
		return text;
	BString line(translate ? B_TRANSLATE_NOCOLLECT(kEventTexts[type])
		: kEventTexts[type]);
	line.ReplaceAll("%text%", text);
	return line;
}


static BString
clock_text(int64 when, bool seconds)
{
	BString text;
	BTimeFormat().Format(text, (time_t)when,
		seconds ? B_MEDIUM_TIME_FORMAT : B_SHORT_TIME_FORMAT);
	return text;
}


static BStringView*
caption(const char* text)
{
	BStringView* view = new BStringView(NULL, text);
	view->SetHighUIColor(B_PANEL_TEXT_COLOR);
	view->SetExplicitAlignment(BAlignment(B_ALIGN_RIGHT, B_ALIGN_VERTICAL_UNSET));
	return view;
}


static BStringView*
value_view(const char* name)
{
	BStringView* view = new BStringView(name, "\xe2\x80\x94");
	view->SetTruncation(B_TRUNCATE_END);
	view->SetExplicitMinSize(BSize(60, B_SIZE_UNSET));
	view->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));
	return view;
}


StatisticsView::StatisticsView()
	:
	BView("statistics", B_WILL_DRAW),
	fLastIn(0),
	fLastOut(0),
	fLastStats(0),
	fRateIn(0),
	fRateOut(0),
	fLastRemoved(0)
{
	SetViewUIColor(B_PANEL_BACKGROUND_COLOR);

	fReceivedTile = new StatTile("received", B_TRANSLATE("Received"));
	fSentTile = new StatTile("sent", B_TRANSLATE("Sent"));
	fTimeTile = new StatTile("time", B_TRANSLATE("Connected for"));
	fRoutesTile = new StatTile("routes",
		B_TRANSLATE("Routes put back and removed"));
	fGraph = new SpeedGraph();
	fServer = value_view("server");
	fTunnelIP = value_view("tunnelIP");
	fNetwork = value_view("network");

	fList = new BColumnListView("events", 0, B_FANCY_BORDER, false);
	fList->AddColumn(text_column(B_TRANSLATE("Time"),
		be_plain_font->StringWidth("00:00:00 AM") + 16), 0);
	fList->AddColumn(text_column(B_TRANSLATE("What happened"), 340), 1);
	fList->SetSortingEnabled(false);
	fList->SetExplicitMinSize(BSize(240, 100));

	BStringView* title = new BStringView("eventsTitle", B_TRANSLATE("Events"));
	title->SetFont(be_bold_font);
	title->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));
	BButton* copy = new BButton("copy", B_TRANSLATE("Copy for a report"),
		new BMessage(kMsgCopyReport));
	copy->SetToolTip(B_TRANSLATE("Copies the state and the events, without "
		"addresses, names and positions"));

	BLayoutBuilder::Group<>(this, B_VERTICAL, B_USE_DEFAULT_SPACING)
		.SetInsets(B_USE_DEFAULT_SPACING)
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.Add(fReceivedTile)
			.Add(fSentTile)
			.Add(fTimeTile)
			.Add(fRoutesTile)
		.End()
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.AddGroup(B_VERTICAL, B_USE_DEFAULT_SPACING, 0.45f)
				.Add(fGraph)
				.AddGrid(B_USE_DEFAULT_SPACING, B_USE_SMALL_SPACING, 0.0f)
					.Add(caption(B_TRANSLATE("Server:")), 0, 0)
					.Add(fServer, 1, 0)
					.Add(caption(B_TRANSLATE("IP in the tunnel:")), 0, 1)
					.Add(fTunnelIP, 1, 1)
					.Add(caption(B_TRANSLATE("Network used:")), 0, 2)
					.Add(fNetwork, 1, 2)
				.End()
			.End()
			.AddGroup(B_VERTICAL, B_USE_SMALL_SPACING, 0.55f)
				.Add(title)
				.Add(fList)
				.AddGroup(B_HORIZONTAL, 0)
					.AddGlue()
					.Add(copy)
				.End()
			.End()
		.End();
	_UpdateTiles();
}


void
StatisticsView::SetStatus(const SessionStatus& status)
{
	bool wasConnected = fStatus.state == VPN_STATE_CONNECTED;
	fStatus = status;
	if (!wasConnected && status.state == VPN_STATE_CONNECTED) {
		// The counters start again, and so do the speeds.
		fLastIn = 0;
		fLastOut = 0;
		fLastStats = 0;
	}

	const char* const dash = "\xe2\x80\x94";
	BString server;
	if (status.hasProfile) {
		server << status.profile.fServer;
		if (status.profile.fBackendType != VPN_BACKEND_TAILSCALE)
			server << ":" << (uint32)status.profile.fPort;
		const char* const kinds[] = { "OpenVPN", "WireGuard", "IPSec",
			"Tailscale" };
		if (status.profile.fBackendType >= 0 && status.profile.fBackendType < 4)
			server << ", " << kinds[status.profile.fBackendType];
		fSecrets.push_back(status.profile.fServer);
		fSecrets.push_back(status.profile.fName);
		if (fSecrets.size() > 40)
			fSecrets.erase(fSecrets.begin(), fSecrets.begin() + 20);
	}
	fServer->SetText(server.Length() > 0 ? server.String() : dash);
	fTunnelIP->SetText(status.localIP.Length() > 0
		? status.localIP.String() : dash);
	fNetwork->SetText(status.HasSession() && status.carrier.Length() > 0
		? status.carrier.String() : dash);
	_UpdateTiles();
}


void
StatisticsView::SetStats(const VPNStats& stats)
{
	bigtime_t now = system_time();
	if (fLastStats > 0 && stats.fBytesIn >= fLastIn
			&& stats.fBytesOut >= fLastOut) {
		// Several can arrive at once; they'd make a speed out of nothing.
		if (now - fLastStats < 300000)
			return;
		float seconds = (now - fLastStats) / 1000000.0f;
		fRateIn = (stats.fBytesIn - fLastIn) / seconds;
		fRateOut = (stats.fBytesOut - fLastOut) / seconds;
	} else {
		fRateIn = 0;
		fRateOut = 0;
	}
	fLastIn = stats.fBytesIn;
	fLastOut = stats.fBytesOut;
	fLastStats = now;
	fStats = stats;
	_UpdateTiles();
}


void
StatisticsView::Tick()
{
	if (fLastStats > 0 && system_time() - fLastStats > 3000000) {
		fRateIn = 0;
		fRateOut = 0;
	}
	bool connected = fStatus.state == VPN_STATE_CONNECTED;
	fGraph->Add(connected ? fRateIn : 0, connected ? fRateOut : 0);
	_UpdateTiles();
}


void
StatisticsView::_UpdateTiles()
{
	bool connected = fStatus.state == VPN_STATE_CONNECTED;
	BString note(B_TRANSLATE("now %speed%"));
	BString in(note);
	in.ReplaceAll("%speed%", format_speed(connected ? fRateIn : 0));
	BString out(note);
	out.ReplaceAll("%speed%", format_speed(connected ? fRateOut : 0));
	fReceivedTile->Set(format_bytes(fStats.fBytesIn), in);
	fSentTile->Set(format_bytes(fStats.fBytesOut), out);

	if (connected && fStats.fConnectedSince > 0) {
		BString since(B_TRANSLATE("since %time%"));
		since.ReplaceAll("%time%",
			clock_text(fStats.fConnectedSince, false));
		fTimeTile->Set(format_duration(time(NULL) - fStats.fConnectedSince),
			since);
	} else
		fTimeTile->Set("\xe2\x80\x94", B_TRANSLATE("not connected"));

	BString count;
	count << fStatus.routesRemoved;
	BString last;
	if (fStatus.routesRemoved > 0 && fLastRemoved > 0) {
		last = B_TRANSLATE("the last at %time%");
		last.ReplaceAll("%time%", clock_text(fLastRemoved, false));
	} else
		last = B_TRANSLATE("ways around the VPN");
	fRoutesTile->Set(count, last);
}


void
StatisticsView::_Add(const Event& event)
{
	fEvents.push_back(event);
	if (event.type == VPN_EVENT_ROUTE_REMOVED)
		fLastRemoved = event.time;

	// The newest on top.
	BRow* row = new BRow();
	row->SetField(new BStringField(clock_text(event.time, true)), 0);
	row->SetField(new BStringField(event_text(event.type, event.text, true)),
		1);
	fList->AddRow(row, (int32)0);
	if (fEvents.size() > kMaxEvents) {
		fEvents.erase(fEvents.begin());
		BRow* oldest = fList->RowAt(fList->CountRows() - 1);
		fList->RemoveRow(oldest);
		delete oldest;
	}
}


void
StatisticsView::AddEvents(const BMessage& message)
{
	Event event;
	for (int32 i = 0; message.FindInt32(kFieldEvent, i, &event.type) == B_OK;
			i++) {
		event.time = message.GetInt64(kFieldEventTime, i, time(NULL));
		event.text = message.GetString(kFieldEventText, i, "");
		_Add(event);
	}
	_UpdateTiles();
}


void
StatisticsView::AddNote(const char* text)
{
	Event event;
	event.type = -1;
	event.time = time(NULL);
	event.text = text;
	_Add(event);
}


// Takes out everything that tells who or where the user is: the names and
// servers of the connections, all addresses, and whatever else looks like a
// host name.
BString
StatisticsView::_Scrub(const BString& text) const
{
	BString line(text);
	for (size_t i = 0; i < fSecrets.size(); i++) {
		if (fSecrets[i].Length() > 0)
			line.ReplaceAll(fSecrets[i], "<name>");
	}

	BString result;
	int32 length = line.Length();
	for (int32 i = 0; i < length;) {
		int32 end = i;
		while (end < length && (isalnum((uint8)line[end]) || line[end] == '.'
				|| line[end] == ':' || line[end] == '-' || line[end] == '_'
				|| line[end] == '@')) {
			end++;
		}
		if (end == i) {
			result << line[i++];
			continue;
		}
		BString word(line.String() + i, end - i);
		i = end;

		BString core(word);
		while (core.EndsWith(".") || core.EndsWith(":"))
			core.SetTo(core, core.Length() - 1);
		BString tail(word.String() + core.Length());
		int32 colon = core.FindLast(':');
		BString host(core);
		if (colon > 0 && core.FindFirst(':') == colon)
			host.SetTo(core, colon);

		uint8 raw[16];
		if (inet_pton(AF_INET, host, raw) == 1
				|| inet_pton(AF_INET6, core, raw) == 1) {
			result << "<address>" << tail;
		} else if (core.FindFirst('@') >= 0
				|| (host.FindFirst('.') > 0
					&& isalpha((uint8)host[host.Length() - 1]))) {
			result << "<name>" << tail;
		} else
			result << word;
	}
	return result;
}


BString
StatisticsView::Report() const
{
	BString report("Sotoportego");
	app_info info;
	version_info version;
	if (be_app->GetAppInfo(&info) == B_OK) {
		BFile file(&info.ref, B_READ_ONLY);
		BAppFileInfo fileInfo(&file);
		if (fileInfo.GetVersionInfo(&version, B_APP_VERSION_KIND) == B_OK) {
			report << " " << version.major << "." << version.middle << "."
				<< version.minor;
		}
	}
	const char* const backends[] = { "OpenVPN", "WireGuard", "IPSec",
		"Tailscale" };
	const char* const routings[] = { "default", "profile", "all" };
	const char* const dns[] = { "default", "VPN", "own" };
	const char* const traffics[] = { "outside", "inside", "nowhere" };
	const Protection& protection = fStatus.protection;
	report << "\nState: " << vpn_state_name(fStatus.state)
		<< ", protection: " << protection_name(protection.level);
	if (fStatus.hasProfile) {
		report << "\nBackend: " << backends[fStatus.profile.fBackendType % 4]
			<< ", asks for traffic: " << routings[fStatus.profile.fRouting % 3]
			<< ", DNS: " << dns[fStatus.profile.fDns % 3];
	}
	report << "\nTraffic: " << traffics[protection.traffic % 3]
		<< ", networks in the tunnel: " << (int32)protection.networks.size()
		<< "\nDNS servers: " << (int32)protection.dnsServers.size()
		<< (protection.dnsInside ? ", inside" : ", outside")
		<< "\nIPv6 outside: " << (protection.ipv6Outside ? "yes" : "no")
		<< "\nNetwork: " << fStatus.carrier
		<< "\nRoutes removed: " << fStatus.routesRemoved << "\n\n";

	for (size_t i = 0; i < fEvents.size(); i++) {
		const Event& event = fEvents[i];
		// The notes are in the user's language and about their profiles.
		if (event.type < 0)
			continue;
		char stamp[32];
		time_t when = (time_t)event.time;
		struct tm local;
		localtime_r(&when, &local);
		strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &local);
		BString text(event.text);
		if (event.type == VPN_EVENT_CONNECTING
				|| event.type == VPN_EVENT_CONNECTED) {
			text = "<server>";
		}
		report << stamp << "  "
			<< event_text(event.type, _Scrub(text), false) << "\n";
	}
	return report;
}
