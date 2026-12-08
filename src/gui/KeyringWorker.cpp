/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */


#include "KeyringWorker.h"

#include <Key.h>
#include <KeyStore.h>
#include <Message.h>


static const uint32 kMsgKeyringLoad		= 'kLod';
static const uint32 kMsgKeyringSave		= 'kSav';
static const uint32 kMsgKeyringForget	= 'kFgt';


KeyringWorker::KeyringWorker()
	:
	BLooper("keyring worker")
{
}


/*static*/ BString
KeyringWorker::_KeyId(const char* profile, int32 kind)
{
	if (kind == kAuthKey) {
		BString id("tsauth:");
		id << profile;
		return id;
	}
	return BString(profile);
}


/*static*/ void
KeyringWorker::Load(const BMessenger& worker, const char* profile,
	SecretKind kind, const BMessenger& replyTo, uint32 replyWhat)
{
	BMessage request(kMsgKeyringLoad);
	request.AddString("profile", profile);
	request.AddInt32("kind", kind);
	request.AddMessenger("reply_to", replyTo);
	request.AddUInt32("reply_what", replyWhat);
	worker.SendMessage(&request);
}


/*static*/ void
KeyringWorker::Save(const BMessenger& worker, const char* profile,
	SecretKind kind, const char* user, const char* secret)
{
	BMessage request(kMsgKeyringSave);
	request.AddString("profile", profile);
	request.AddInt32("kind", kind);
	request.AddString("user", user != NULL ? user : "");
	request.AddString("secret", secret != NULL ? secret : "");
	worker.SendMessage(&request);
}


/*static*/ void
KeyringWorker::Forget(const BMessenger& worker, const char* profile,
	SecretKind kind)
{
	BMessage request(kMsgKeyringForget);
	request.AddString("profile", profile);
	request.AddInt32("kind", kind);
	worker.SendMessage(&request);
}


void
KeyringWorker::MessageReceived(BMessage* message)
{
	if (message->what != kMsgKeyringLoad && message->what != kMsgKeyringSave
			&& message->what != kMsgKeyringForget) {
		BLooper::MessageReceived(message);
		return;
	}

	const char* profile = NULL;
	int32 kind = kPassword;
	if (message->FindString("profile", &profile) != B_OK || profile == NULL
			|| *profile == '\0')
		return;
	message->FindInt32("kind", &kind);
	BString id = _KeyId(profile, kind);

	BKeyStore keystore;
	switch (message->what) {
		case kMsgKeyringLoad:
		{
			BMessenger replyTo;
			uint32 replyWhat = 0;
			if (message->FindMessenger("reply_to", &replyTo) != B_OK
					|| message->FindUInt32("reply_what", &replyWhat) != B_OK)
				return;

			BMessage reply(replyWhat);
			reply.AddString("profile", profile);
			reply.AddInt32("kind", kind);
			BPasswordKey key;
			bool found = keystore.GetKey(B_KEY_TYPE_PASSWORD, id.String(), key)
					== B_OK
				&& BString(key.Password()).Length() > 0;
			reply.AddBool("found", found);
			if (found) {
				reply.AddString("user", key.SecondaryIdentifier());
				reply.AddString("secret", key.Password());
			}
			replyTo.SendMessage(&reply);
			break;
		}

		case kMsgKeyringSave:
		{
			const char* user = "";
			const char* secret = "";
			message->FindString("user", &user);
			message->FindString("secret", &secret);
			if (secret == NULL || *secret == '\0')
				break;
			// AddKey refuses to overwrite, so drop any prior secret first.
			BPasswordKey existing;
			if (keystore.GetKey(B_KEY_TYPE_PASSWORD, id.String(), existing)
					== B_OK)
				keystore.RemoveKey(existing);
			BPasswordKey key(secret, B_KEY_PURPOSE_NETWORK, id.String(),
				kind == kPassword && user != NULL ? user : "");
			keystore.AddKey(key);
			break;
		}

		case kMsgKeyringForget:
		{
			BPasswordKey existing;
			if (keystore.GetKey(B_KEY_TYPE_PASSWORD, id.String(), existing)
					== B_OK)
				keystore.RemoveKey(existing);
			break;
		}
	}
}
