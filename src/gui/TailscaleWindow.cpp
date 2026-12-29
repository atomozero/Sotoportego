/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "TailscaleWindow.h"

#include <Catalog.h>
#include <Alert.h>
#include <Button.h>
#include <LayoutBuilder.h>
#include <Message.h>
#include <String.h>
#include <StringView.h>
#include <TextControl.h>
#include "Theme.h"


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Add Tailscale"


const char* const kFieldTsName		= "soto:gui:tsname";
const char* const kFieldTsUrl		= "soto:gui:tsurl";
const char* const kFieldTsAuthKey	= "soto:gui:tsauthkey";

static const uint32 kMsgAdd		= 'twAd';
static const uint32 kMsgCancel	= 'twCa';

static const char* const kDefaultControlURL = "controlplane.tailscale.com";


TailscaleWindow::TailscaleWindow(BWindow* parent, const BMessenger& target,
	uint32 onOK)
	:
	BWindow(BRect(0, 0, 400, 200), B_TRANSLATE("Add a Tailscale network"),
		B_MODAL_WINDOW_LOOK, B_MODAL_APP_WINDOW_FEEL,
		B_AUTO_UPDATE_SIZE_LIMITS | B_NOT_RESIZABLE | B_NOT_ZOOMABLE
			| B_CLOSE_ON_ESCAPE),
	fTarget(target),
	fOnOK(onOK),
	fNameField(NULL),
	fUrlField(NULL),
	fAuthKeyField(NULL),
	fAddButton(NULL),
	fCancelButton(NULL)
{
	BStringView* heading = new BStringView("heading", B_TRANSLATE("Join a Tailscale network"));
	BFont bold(be_bold_font);
	heading->SetFont(&bold);

	BStringView* blurb = new BStringView("blurb",
		B_TRANSLATE("When you connect, your browser opens to sign in."));

	fNameField = new BTextControl("name", B_TRANSLATE("Name:"), "my-tailnet", NULL);
	// The control server: the public coordination server by default; a Headscale
	// base URL (host or https://host) for self-hosted.
	fUrlField = new BTextControl("url", B_TRANSLATE("Control server:"),
		kDefaultControlURL, NULL);
	// Optional pre-auth key. Leave blank to sign in through the browser (SSO);
	// paste a key from the admin console to register this node non-interactively.
	fAuthKeyField = new BTextControl("authkey", B_TRANSLATE("Auth key (optional):"), "",
		NULL);

	BStringView* authHint = new BStringView("authhint",
		B_TRANSLATE("Leave it empty to sign in with your browser."));
	BFont hintFont(be_plain_font);
	hintFont.SetSize(be_plain_font->Size() - 1);
	authHint->SetFont(&hintFont);
	authHint->SetHighColor(muted_text_color());

	fAddButton = new BButton("add", B_TRANSLATE("Add"), new BMessage(kMsgAdd));
	fAddButton->MakeDefault(true);
	fCancelButton = new BButton("cancel", B_TRANSLATE("Cancel"), new BMessage(kMsgCancel));

	BLayoutBuilder::Group<>(this, B_VERTICAL, B_USE_DEFAULT_SPACING)
		.SetInsets(B_USE_WINDOW_INSETS)
		.Add(heading)
		.Add(blurb)
		.Add(fNameField)
		.Add(fUrlField)
		.Add(fAuthKeyField)
		.Add(authHint)
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.AddGlue()
			.Add(fCancelButton)
			.Add(fAddButton)
		.End();

	if (parent != NULL)
		CenterIn(parent->Frame());
	else
		CenterOnScreen();

	fNameField->MakeFocus(true);
}


void
TailscaleWindow::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgAdd:
		{
			BString name(fNameField->Text());
			name.Trim();
			if (name.Length() == 0) {
				BAlert* alert = new BAlert("noName",
					B_TRANSLATE("The network needs a name."), B_TRANSLATE("OK"));
				alert->SetFlags(alert->Flags() | B_CLOSE_ON_ESCAPE);
				alert->Go();
				break;
			}
			BString url(fUrlField->Text());
			url.Trim();
			if (url.Length() == 0)
				url = kDefaultControlURL;

			BString authKey(fAuthKeyField->Text());
			authKey.Trim();

			BMessage reply(fOnOK);
			reply.AddString(kFieldTsName, name);
			reply.AddString(kFieldTsUrl, url);
			reply.AddString(kFieldTsAuthKey, authKey);
			fTarget.SendMessage(&reply);
			PostMessage(B_QUIT_REQUESTED);
			break;
		}
		case kMsgCancel:
			PostMessage(B_QUIT_REQUESTED);
			break;
		default:
			BWindow::MessageReceived(message);
			break;
	}
}
