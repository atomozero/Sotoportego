/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "CredentialsWindow.h"

#include <Catalog.h>
#include <Button.h>
#include <CheckBox.h>
#include <LayoutBuilder.h>
#include <Message.h>
#include <StringView.h>
#include <TextControl.h>
#include <TextView.h>

#include "VPNProtocol.h"


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Sign in"


const char* const kFieldRemember = "soto:gui:remember";

static const uint32 kMsgOK		= 'cwOK';
static const uint32 kMsgCancel	= 'cwCa';


CredentialsWindow::CredentialsWindow(BWindow* parent, const BMessenger& target,
	uint32 onOK, uint32 onCancel, const char* profileName,
	const BString& prefilledUser)
	:
	BWindow(BRect(0, 0, 360, 180), B_TRANSLATE("Sign in"),
		B_MODAL_WINDOW_LOOK, B_MODAL_APP_WINDOW_FEEL,
		B_AUTO_UPDATE_SIZE_LIMITS | B_NOT_RESIZABLE | B_NOT_ZOOMABLE
			| B_CLOSE_ON_ESCAPE),
	fTarget(target),
	fOnOK(onOK),
	fOnCancel(onCancel),
	fUserField(NULL),
	fPasswordField(NULL),
	fRememberBox(NULL),
	fOKButton(NULL),
	fCancelButton(NULL),
	fSent(false)
{
	BString prompt(B_TRANSLATE("Sign in to %name%"));
	prompt.ReplaceAll("%name%", profileName);
	BStringView* promptView = new BStringView("prompt", prompt.String());
	BFont bold(be_bold_font);
	promptView->SetFont(&bold);

	fUserField = new BTextControl("user", B_TRANSLATE("User name:"), prefilledUser.String(),
		NULL);
	fPasswordField = new BTextControl("password", B_TRANSLATE("Password:"), "", NULL);
	// Mask the password as the user types.
	if (fPasswordField->TextView() != NULL)
		fPasswordField->TextView()->HideTyping(true);

	fRememberBox = new BCheckBox("remember", B_TRANSLATE("Remember the password"), NULL);

	fOKButton = new BButton("ok", B_TRANSLATE("Connect"), new BMessage(kMsgOK));
	fOKButton->MakeDefault(true);
	fCancelButton = new BButton("cancel", B_TRANSLATE("Cancel"),
		new BMessage(kMsgCancel));

	BLayoutBuilder::Group<>(this, B_VERTICAL, B_USE_DEFAULT_SPACING)
		.SetInsets(B_USE_WINDOW_INSETS)
		.Add(promptView)
		.Add(fUserField)
		.Add(fPasswordField)
		.Add(fRememberBox)
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.AddGlue()
			.Add(fCancelButton)
			.Add(fOKButton)
		.End();

	if (parent != NULL)
		CenterIn(parent->Frame());
	else
		CenterOnScreen();

	// Put the cursor where the user is likely to type next.
	if (prefilledUser.Length() == 0)
		fUserField->MakeFocus(true);
	else
		fPasswordField->MakeFocus(true);
}


void
CredentialsWindow::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgOK:
		{
			BMessage reply(fOnOK);
			reply.AddString(kFieldUsername, fUserField->Text());
			reply.AddString(kFieldPassword, fPasswordField->Text());
			reply.AddBool(kFieldRemember,
				fRememberBox->Value() == B_CONTROL_ON);
			fTarget.SendMessage(&reply);
			fSent = true;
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


bool
CredentialsWindow::QuitRequested()
{
	if (!fSent) {
		BMessage cancel(fOnCancel);
		fTarget.SendMessage(&cancel);
	}
	return true;
}
