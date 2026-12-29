/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef PROFILE_WINDOW_H
#define PROFILE_WINDOW_H


#include <Messenger.h>
#include <Window.h>

#include <vector>

#include "VPNProfile.h"

class BButton;
class BCheckBox;
class BRadioButton;
class BTextControl;


// Edits the settings of a connection. When the user saves, the target gets a
// kMsgProfileEdited with the archived profile (kFieldProfile), its former name
// (kFieldProfileOldName) and what the window itself keeps:
static const uint32 kMsgProfileEdited = 'pwOK';
static const char* const kFieldAtLaunch = "soto:gui:atLaunch";
static const char* const kFieldForgetPassword = "soto:gui:forget";


class ProfileWindow : public BWindow {
public:
	// `asks`: what the profile itself wants in the tunnel, in words; and
	// whether that is everything.
								ProfileWindow(BWindow* parent,
									const BMessenger& target,
									const VPNProfile& profile, bool atLaunch,
									const char* asks, bool asksAll,
									const std::vector<BString>& otherNames);

	virtual	void				MessageReceived(BMessage* message);

private:
			void				_Save();

			BMessenger			fTarget;
			VPNProfile			fProfile;
			std::vector<BString> fOtherNames;
			bool				fRoutingTouched;
			bool				fDnsTouched;

			BTextControl*		fName;
			BTextControl*		fServer;
			BTextControl*		fUser;
			BRadioButton*		fRouteProfile;
			BRadioButton*		fRouteAll;
			BRadioButton*		fDnsVpn;
			BRadioButton*		fDnsOwn;
			BCheckBox*			fAtLaunch;
			BCheckBox*			fReconnect;
			BCheckBox*			fForget;
};


#endif	// PROFILE_WINDOW_H
