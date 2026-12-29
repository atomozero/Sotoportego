/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "ProfileWindow.h"

#include <Alert.h>
#include <Box.h>
#include <Button.h>
#include <Catalog.h>
#include <CheckBox.h>
#include <LayoutBuilder.h>
#include <RadioButton.h>
#include <StringView.h>
#include <TextControl.h>

#include "VPNProtocol.h"
#include "Widgets.h"


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Edit connection"


static const uint32 kMsgSave		= 'pwSv';
static const uint32 kMsgRouting		= 'pwRt';
static const uint32 kMsgDns			= 'pwDn';


// The note under a choice, in line with its text.
static BView*
note(const char* text)
{
	BStringView* view = new BStringView(NULL, text);
	BFont font = small_font();
	view->SetFont(&font);
	view->SetHighColor(muted_text_color());
	return BLayoutBuilder::Group<>(B_HORIZONTAL, 0)
		.SetInsets(20, 0, 0, 0)
		.Add(view)
		.AddGlue()
		.View();
}


static BBox*
box(const char* name, const char* label, BView* inside)
{
	BBox* view = new BBox(name);
	view->SetLabel(label);
	view->AddChild(inside);
	return view;
}


ProfileWindow::ProfileWindow(BWindow* parent, const BMessenger& target,
	const VPNProfile& profile, bool atLaunch, const char* asks,
	bool asksAll, const std::vector<BString>& otherNames)
	:
	BWindow(BRect(0, 0, 440, 400), "", B_TITLED_WINDOW_LOOK,
		B_MODAL_APP_WINDOW_FEEL, B_AUTO_UPDATE_SIZE_LIMITS | B_NOT_RESIZABLE
			| B_NOT_ZOOMABLE | B_NOT_MINIMIZABLE | B_CLOSE_ON_ESCAPE),
	fTarget(target),
	fProfile(profile),
	fOtherNames(otherNames),
	fRoutingTouched(false),
	fDnsTouched(false),
	fUser(NULL),
	fRouteProfile(NULL),
	fRouteAll(NULL),
	fDnsVpn(NULL),
	fDnsOwn(NULL),
	fForget(NULL)
{
	BString title(B_TRANSLATE("Edit \"%name%\""));
	title.ReplaceAll("%name%", profile.fName);
	SetTitle(title);

	bool openVpn = profile.fBackendType == VPN_BACKEND_OPENVPN;
	bool tailscale = profile.fBackendType == VPN_BACKEND_TAILSCALE;

	fName = new BTextControl("name", B_TRANSLATE("Name:"), profile.fName,
		NULL);
	BString server(profile.fServer);
	if (!tailscale)
		server << ":" << (uint32)profile.fPort;
	fServer = new BTextControl("server", B_TRANSLATE("Server:"), server, NULL);
	// OpenVPN and WireGuard take the server from their file.
	fServer->SetEnabled(tailscale);
	if (!tailscale) {
		fServer->SetToolTip(B_TRANSLATE("The server is part of the imported "
			"file"));
	}

	BGridView* fields = new BGridView(B_USE_DEFAULT_SPACING,
		B_USE_SMALL_SPACING);
	BLayoutBuilder::Grid<> grid(fields);
	grid.AddTextControl(fName, 0, 0, B_ALIGN_RIGHT);
	grid.AddTextControl(fServer, 0, 1, B_ALIGN_RIGHT);
	if (openVpn) {
		fUser = new BTextControl("user", B_TRANSLATE("User name:"),
			profile.fUsername, NULL);
		grid.AddTextControl(fUser, 0, 2, B_ALIGN_RIGHT);
	}

	BGroupLayout* main = BLayoutBuilder::Group<>(this, B_VERTICAL,
			B_USE_DEFAULT_SPACING)
		.SetInsets(B_USE_WINDOW_INSETS)
		.Add(fields)
		.Layout();

	if (!tailscale) {
		fRouteProfile = new BRadioButton("routeProfile",
			B_TRANSLATE("What the profile asks for"),
			new BMessage(kMsgRouting));
		fRouteAll = new BRadioButton("routeAll", B_TRANSLATE("All traffic"),
			new BMessage(kMsgRouting));
		BString now(B_TRANSLATE("In its file: %what%"));
		now.ReplaceAll("%what%", asks);
		BGroupView* inside = new BGroupView(B_VERTICAL, 2);
		BLayoutBuilder::Group<>(inside)
			.SetInsets(B_USE_DEFAULT_SPACING, B_USE_SMALL_SPACING,
				B_USE_DEFAULT_SPACING, B_USE_SMALL_SPACING)
			.Add(fRouteProfile)
			.Add(note(now))
			.Add(fRouteAll)
			.Add(note(openVpn
				? B_TRANSLATE("Even when it names only some networks")
				: B_TRANSLATE("Only for OpenVPN: WireGuard follows its "
					"file")));
		main->AddView(box("routing",
			B_TRANSLATE("What goes through the VPN"), inside));
		bool all = openVpn && profile.fRouting != PROFILE_ROUTING_PROFILE;
		(all ? fRouteAll : fRouteProfile)->SetValue(B_CONTROL_ON);
		fRouteAll->SetEnabled(openVpn);

		fDnsVpn = new BRadioButton("dnsVpn",
			B_TRANSLATE("The DNS servers of the VPN"), new BMessage(kMsgDns));
		fDnsOwn = new BRadioButton("dnsOwn",
			B_TRANSLATE("Those of my network"), new BMessage(kMsgDns));
		inside = new BGroupView(B_VERTICAL, 2);
		BLayoutBuilder::Group<>(inside)
			.SetInsets(B_USE_DEFAULT_SPACING, B_USE_SMALL_SPACING,
				B_USE_DEFAULT_SPACING, B_USE_SMALL_SPACING)
			.Add(fDnsVpn)
			.Add(fDnsOwn)
			.Add(note(B_TRANSLATE("Who runs the network sees the names you "
				"look up")));
		main->AddView(box("dns", B_TRANSLATE("Names (DNS)"), inside));
		(profile.UsesVpnDns(openVpn || asksAll) ? fDnsVpn : fDnsOwn)
			->SetValue(B_CONTROL_ON);
	} else {
		main->AddView(new NoteView("exitNode", B_TRANSLATE("Tailscale carries "
			"only the traffic to your devices, until you choose an exit node "
			"in Tailscale > Peers."), TONE_NEUTRAL,
			be_plain_font->Size() * 32));
	}

	fAtLaunch = new BCheckBox("atLaunch",
		B_TRANSLATE("Connect when Sotoportego starts"), NULL);
	fAtLaunch->SetValue(atLaunch ? B_CONTROL_ON : B_CONTROL_OFF);
	fReconnect = new BCheckBox("reconnect",
		B_TRANSLATE("Connect again after a drop"), NULL);
	fReconnect->SetValue(profile.fReconnect ? B_CONTROL_ON : B_CONTROL_OFF);
	BGroupView* inside = new BGroupView(B_VERTICAL, 2);
	BLayoutBuilder::Group<>(inside)
		.SetInsets(B_USE_DEFAULT_SPACING, B_USE_SMALL_SPACING,
			B_USE_DEFAULT_SPACING, B_USE_SMALL_SPACING)
		.Add(fAtLaunch)
		.Add(fReconnect);
	if (openVpn) {
		fForget = new BCheckBox("forget",
			B_TRANSLATE("Forget the saved password"), NULL);
		inside->GroupLayout()->AddView(fForget);
	}
	main->AddView(box("connection", B_TRANSLATE("Connection"), inside));

	BButton* save = new BButton("save", B_TRANSLATE("Save"),
		new BMessage(kMsgSave));
	BButton* cancel = new BButton("cancel", B_TRANSLATE("Cancel"),
		new BMessage(B_QUIT_REQUESTED));
	save->MakeDefault(true);
	main->AddView(BLayoutBuilder::Group<>(B_HORIZONTAL)
		.AddGlue()
		.Add(cancel)
		.Add(save)
		.View());

	fName->MakeFocus(true);
	ResizeToPreferred();
	if (parent != NULL)
		CenterIn(parent->Frame());
	MoveOnScreen();
}


void
ProfileWindow::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgSave:
			_Save();
			break;
		case kMsgRouting:
			fRoutingTouched = true;
			break;
		case kMsgDns:
			fDnsTouched = true;
			break;
		default:
			BWindow::MessageReceived(message);
			break;
	}
}


void
ProfileWindow::_Save()
{
	BString name(fName->Text());
	name.Trim();
	BString problem;
	if (name.Length() == 0)
		problem = B_TRANSLATE("The connection needs a name.");
	for (size_t i = 0; i < fOtherNames.size(); i++) {
		if (fOtherNames[i] == name)
			problem = B_TRANSLATE("Another connection has this name already.");
	}
	if (problem.Length() > 0) {
		BAlert* alert = new BAlert("name", problem, B_TRANSLATE("OK"));
		alert->SetFlags(alert->Flags() | B_CLOSE_ON_ESCAPE);
		alert->Go(NULL);
		fName->MakeFocus(true);
		return;
	}

	BMessage edited(kMsgProfileEdited);
	edited.AddString(kFieldProfileOldName, fProfile.fName);
	fProfile.fName = name;
	if (fProfile.fBackendType == VPN_BACKEND_TAILSCALE) {
		BString server(fServer->Text());
		server.Trim();
		if (server.Length() > 0)
			fProfile.fServer = server;
	}
	bool forget = fForget != NULL && fForget->Value() == B_CONTROL_ON;
	if (fUser != NULL && fProfile.fUsername != fUser->Text()) {
		// The password is saved together with the name it belongs to.
		fProfile.fUsername = fUser->Text();
		forget = true;
	}
	// A profile that was never changed keeps the behaviour of older versions.
	if (fRoutingTouched) {
		fProfile.fRouting = fRouteAll->Value() == B_CONTROL_ON
			? PROFILE_ROUTING_ALL : PROFILE_ROUTING_PROFILE;
	}
	if (fDnsTouched || (fRoutingTouched && fDnsVpn != NULL)) {
		fProfile.fDns = fDnsOwn->Value() == B_CONTROL_ON
			? PROFILE_DNS_OWN : PROFILE_DNS_VPN;
	}
	fProfile.fReconnect = fReconnect->Value() == B_CONTROL_ON;

	BMessage archive;
	fProfile.Archive(&archive);
	edited.AddMessage(kFieldProfile, &archive);
	edited.AddBool(kFieldAtLaunch, fAtLaunch->Value() == B_CONTROL_ON);
	edited.AddBool(kFieldForgetPassword, forget);
	fTarget.SendMessage(&edited);
	PostMessage(B_QUIT_REQUESTED);
}
