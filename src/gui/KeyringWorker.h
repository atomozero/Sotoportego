/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef KEYRING_WORKER_H
#define KEYRING_WORKER_H


#include <Looper.h>
#include <Messenger.h>
#include <String.h>


// Every BKeyStore call can block for as long as the user takes to answer
// Haiku's "Application keyring access" prompt, the first time an application
// touches the keyring. Doing that on the window's thread froze the whole
// window (and, during auto-connect, left the profile list empty until the
// prompt was answered). This looper owns all keystore access instead: the
// window posts requests and gets the answers back as messages. One looper,
// one request at a time, so a save followed by a load for the same profile
// can never be reordered.
//
// Secrets are kept per profile name: the OpenVPN/WireGuard password under the
// bare name (username in the key's secondary identifier), and a Tailscale
// pre-auth key under "tsauth:<name>".
class KeyringWorker : public BLooper {
public:
	enum SecretKind {
		kPassword	= 0,	// username + password
		kAuthKey	= 1		// Tailscale pre-auth key
	};

								KeyringWorker();

	virtual	void				MessageReceived(BMessage* message);

	// Request builders. Load answers `replyTo` with a message whose what is
	// `replyWhat`, carrying "profile" (string), "kind" (int32), "found" (bool)
	// and, when found, "user" and "secret" (strings).
	static	void				Load(const BMessenger& worker,
									const char* profile, SecretKind kind,
									const BMessenger& replyTo,
									uint32 replyWhat);
	static	void				Save(const BMessenger& worker,
									const char* profile, SecretKind kind,
									const char* user, const char* secret);
	// Moves what is saved for a profile to its new name.
	static	void				Rename(const BMessenger& worker,
									const char* oldName, const char* newName);
	static	void				Forget(const BMessenger& worker,
									const char* profile, SecretKind kind);

private:
			void				_Rename(const char* oldName,
									const char* newName);
	static	BString				_KeyId(const char* profile, int32 kind);
};


#endif // KEYRING_WORKER_H
