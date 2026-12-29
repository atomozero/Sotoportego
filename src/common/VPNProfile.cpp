/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "VPNProfile.h"

#include <Message.h>

#include "VPNProtocol.h"


VPNProfile::VPNProfile()
	:
	fBackendType(VPN_BACKEND_OPENVPN),
	fName(""),
	fServer(""),
	fPort(1194),
	fUsername(""),
	fProtocol("udp"),
	fConfigPath(""),
	fRouting(PROFILE_ROUTING_DEFAULT),
	fDns(PROFILE_DNS_DEFAULT),
	fReconnect(true),
	fLastUsed(0),
	fAuthKey("")
{
}


VPNProfile::~VPNProfile()
{
}


status_t
VPNProfile::Archive(BMessage* into) const
{
	if (into == NULL)
		return B_BAD_VALUE;

	status_t result = into->AddInt32(kFieldProfileBackend, (int32)fBackendType);
	if (result == B_OK)
		result = into->AddString(kFieldProfileName, fName);
	if (result == B_OK)
		result = into->AddString(kFieldProfileServer, fServer);
	if (result == B_OK)
		result = into->AddInt32(kFieldProfilePort, (int32)fPort);
	if (result == B_OK)
		result = into->AddString(kFieldProfileUsername, fUsername);
	if (result == B_OK)
		result = into->AddString(kFieldProfileProtocol, fProtocol);
	if (result == B_OK)
		result = into->AddString(kFieldProfileConfigPath, fConfigPath);
	if (result == B_OK)
		result = into->AddInt32(kFieldProfileRouting, fRouting);
	if (result == B_OK)
		result = into->AddInt32(kFieldProfileDns, fDns);
	if (result == B_OK)
		result = into->AddBool(kFieldProfileReconnect, fReconnect);
	if (result == B_OK)
		result = into->AddInt64(kFieldProfileLastUsed, fLastUsed);
	// fAuthKey is intentionally NOT archived: the Tailscale pre-auth key is a
	// secret and lives in the BKeyStore, not in the on-disk profile store. It
	// reaches the backend as a transient connect-time field (kFieldAuthKey).

	return result;
}


status_t
VPNProfile::Unarchive(const BMessage& from)
{
	int32 intValue;
	if (from.FindInt32(kFieldProfileBackend, &intValue) == B_OK)
		fBackendType = (VPNBackendType)intValue;

	BString stringValue;
	if (from.FindString(kFieldProfileName, &stringValue) == B_OK)
		fName = stringValue;
	if (from.FindString(kFieldProfileServer, &stringValue) == B_OK)
		fServer = stringValue;
	if (from.FindInt32(kFieldProfilePort, &intValue) == B_OK)
		fPort = (uint16)intValue;
	if (from.FindString(kFieldProfileUsername, &stringValue) == B_OK)
		fUsername = stringValue;
	if (from.FindString(kFieldProfileProtocol, &stringValue) == B_OK)
		fProtocol = stringValue;
	if (from.FindString(kFieldProfileConfigPath, &stringValue) == B_OK)
		fConfigPath = stringValue;
	if (from.FindInt32(kFieldProfileRouting, &intValue) == B_OK)
		fRouting = (ProfileRouting)intValue;
	if (from.FindInt32(kFieldProfileDns, &intValue) == B_OK)
		fDns = (ProfileDns)intValue;
	bool boolValue;
	if (from.FindBool(kFieldProfileReconnect, &boolValue) == B_OK)
		fReconnect = boolValue;
	int64 longValue;
	if (from.FindInt64(kFieldProfileLastUsed, &longValue) == B_OK)
		fLastUsed = longValue;
	if (from.FindString(kFieldProfileAuthKey, &stringValue) == B_OK)
		fAuthKey = stringValue;

	return B_OK;
}


bool
VPNProfile::UsesVpnDns(bool carriesAll) const
{
	return fDns == PROFILE_DNS_VPN
		|| (fDns == PROFILE_DNS_DEFAULT && carriesAll);
}
