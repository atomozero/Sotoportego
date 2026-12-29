/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef SESSION_STATUS_H
#define SESSION_STATUS_H


#include <Message.h>
#include <String.h>

#include "Protection.h"
#include "Theme.h"
#include "VPNProfile.h"
#include "VPNState.h"


// What the daemon last said about the session, and how to put it in words and
// colours. The window and the Deskbar icon share it, so they can't disagree.
struct SessionStatus {
	enum Check {
		CHECK_TRAFFIC,
		CHECK_DNS,
		CHECK_IPV6,
		CHECK_DROP,

		CHECK_COUNT
	};

								SessionStatus();

	// Takes over a kMsgStatusUpdate or a kMsgProtectionUpdate.
			void				Update(const BMessage& message);
	// The daemon is gone: nothing of what it said holds any more.
			void				SetServiceLost();

			bool				IsIdle() const;
	// A session is up, or was and is wanted back.
			bool				HasSession() const;

			Tone				StatusTone() const;
	// One or two words: "Protected".
			BString				Label() const;
	// What that means, in a sentence.
			BString				Sentence() const;
	// The address others see, or which attempt this is.
			BString				Note() const;

			Tone				GetCheck(Check check, BString& title,
									BString& text) const;

			bool				serviceLost;
			VPNState			state;
			Protection			protection;
			BString				detail;
			bool				hasProfile;
			VPNProfile			profile;		// the connected one
			BString				localIP;
			BString				remoteIP;
			BString				externalIP;
			BString				country;
			BString				homeIP;
			BString				homeCountry;
			BString				carrier;
			int32				routesRemoved;
			int32				retrySeconds;	// -1 waits for a network, -2 none
			BString				retryAttempt;
			bool				lookupDecided;
			bool				lookupAllowed;

private:
			BString				_NetworksText() const;
			BString				_RetryText() const;
};


#endif	// SESSION_STATUS_H
