/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "SessionStatus.h"

#include <arpa/inet.h>
#include <stdlib.h>

#include <Catalog.h>
#include <InterfaceDefs.h>

#include "VPNProtocol.h"


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Status"


static BString
fill(const char* pattern, const BString& first, const BString& second = "")
{
	BString text(pattern);
	text.ReplaceAll("%name%", first);
	text.ReplaceAll("%what%", second);
	return text;
}


static BString
joined(const std::vector<BString>& items)
{
	BString text;
	for (size_t i = 0; i < items.size(); i++) {
		if (i > 0)
			text << ", ";
		text << items[i];
	}
	return text;
}


SessionStatus::SessionStatus()
	:
	serviceLost(false),
	state(VPN_STATE_DISCONNECTED),
	protection(),
	detail(),
	hasProfile(false),
	profile(),
	localIP(),
	remoteIP(),
	externalIP(),
	country(),
	homeIP(),
	homeCountry(),
	carrier(),
	routesRemoved(0),
	retrySeconds(-2),
	retryAttempt(),
	lookupDecided(false),
	lookupAllowed(false)
{
}


void
SessionStatus::SetServiceLost()
{
	bool decided = lookupDecided;
	bool allowed = lookupAllowed;
	*this = SessionStatus();
	serviceLost = true;
	lookupDecided = decided;
	lookupAllowed = allowed;
}


void
SessionStatus::Update(const BMessage& message)
{
	serviceLost = false;
	protection.Unarchive(message);
	routesRemoved = message.GetInt32(kFieldRoutesRemoved, routesRemoved);
	carrier = message.GetString(kFieldCarrier, carrier);
	lookupDecided = message.HasBool(kFieldLookupAllowed);
	lookupAllowed = message.GetBool(kFieldLookupAllowed, false);
	retrySeconds = message.GetInt32(kFieldRetrySeconds, -2);
	retryAttempt = message.GetString(kFieldRetryAttempt, "");
	if (message.what != kMsgStatusUpdate)
		return;

	state = (VPNState)message.GetInt32(kFieldState, VPN_STATE_DISCONNECTED);
	detail = message.GetString(kFieldDetail, "");
	bool idle = IsIdle();
	BMessage archive;
	hasProfile = message.FindMessage(kFieldConnectedProfile, &archive) == B_OK;
	if (hasProfile) {
		profile = VPNProfile();
		profile.Unarchive(archive);
	}
	if (idle) {
		localIP = "";
		remoteIP = "";
	}
	localIP = message.GetString(kFieldLocalIP, localIP);
	if (localIP.FindFirst('/') >= 0)
		localIP.Truncate(localIP.FindFirst('/'));
	remoteIP = message.GetString(kFieldRemoteIP, remoteIP);
	if (state != VPN_STATE_CONNECTED) {
		externalIP = "";
		country = "";
	}
	externalIP = message.GetString(kFieldExternalIP, externalIP);
	country = message.GetString(kFieldCountry, country);
	homeIP = message.GetString(kFieldHomeIP, lookupAllowed ? homeIP : "");
	homeCountry = message.GetString(kFieldHomeCountry,
		lookupAllowed ? homeCountry : "");
}


bool
SessionStatus::IsIdle() const
{
	return state == VPN_STATE_DISCONNECTED || state == VPN_STATE_ERROR;
}


bool
SessionStatus::HasSession() const
{
	return state == VPN_STATE_CONNECTED
		|| protection.level == PROTECTION_EXPOSED
		|| protection.level == PROTECTION_BLOCKED;
}


Tone
SessionStatus::StatusTone() const
{
	if (serviceLost)
		return TONE_WARNING;
	switch (protection.level) {
		case PROTECTION_FULL:
			return TONE_GOOD;
		case PROTECTION_PARTIAL:
		case PROTECTION_NETWORKS:
		case PROTECTION_BLOCKED:
			return TONE_WARNING;
		case PROTECTION_EXPOSED:
			return TONE_BAD;
		default:
			return TONE_NEUTRAL;
	}
}


BString
SessionStatus::Label() const
{
	if (serviceLost)
		return B_TRANSLATE("Not known");
	switch (protection.level) {
		case PROTECTION_FULL:
			return B_TRANSLATE("Protected");
		case PROTECTION_PARTIAL:
			return B_TRANSLATE("Partly protected");
		case PROTECTION_NETWORKS:
			return B_TRANSLATE("Some networks only");
		case PROTECTION_EXPOSED:
			return B_TRANSLATE("Not protected");
		case PROTECTION_BLOCKED:
			return B_TRANSLATE("Traffic stopped");
		default:
			break;
	}
	switch (state) {
		case VPN_STATE_CONNECTING:
		case VPN_STATE_RECONNECTING:
			return B_TRANSLATE("Connecting");
		case VPN_STATE_AUTHENTICATING:
			return B_TRANSLATE("Signing in");
		case VPN_STATE_CONNECTED:
			return B_TRANSLATE("Checking");
		default:
			return B_TRANSLATE("Disconnected");
	}
}


// Whether the network ("10.8.0.0/24") holds the address.
static bool
holds(const BString& network, const BString& address)
{
	int32 slash = network.FindFirst('/');
	if (slash < 0)
		return network == address;
	uint32 net;
	uint32 host;
	int bits = atoi(network.String() + slash + 1);
	if (inet_pton(AF_INET, BString(network, slash), &net) != 1
			|| inet_pton(AF_INET, address, &host) != 1 || bits > 32) {
		return false;
	}
	return bits <= 0 || ((ntohl(net) ^ ntohl(host)) >> (32 - bits)) == 0;
}


// The network of the tunnel itself is left out when there are others: nobody
// asked for it.
BString
SessionStatus::_NetworksText() const
{
	std::vector<BString> networks;
	for (size_t i = 0; i < protection.networks.size(); i++) {
		if (!holds(protection.networks[i], localIP))
			networks.push_back(protection.networks[i]);
	}
	if (networks.empty())
		networks = protection.networks;
	if (networks.size() == 1)
		return networks[0];
	BString text;
	if (networks.size() == 2) {
		text = B_TRANSLATE_COMMENT("%name% and %what%",
			"Two networks, such as 10.0.0.0/8 and 192.168.1.0/24");
		return fill(text, networks[0], networks[1]);
	}
	BString count;
	count << (int32)networks.size();
	return fill(B_TRANSLATE("%name% networks"), count);
}


BString
SessionStatus::_RetryText() const
{
	if (retrySeconds == -1)
		return B_TRANSLATE("waiting for a network");
	if (retrySeconds > 0) {
		BString seconds;
		seconds << retrySeconds;
		return fill(B_TRANSLATE("next attempt in %name% s"), seconds);
	}
	return B_TRANSLATE("connecting again");
}


BString
SessionStatus::Sentence() const
{
	if (serviceLost) {
		return B_TRANSLATE("The Sotoportego service has stopped. Don't rely on "
			"the VPN until it runs again.");
	}
	const BString& name = profile.fName;
	bool connected = state == VPN_STATE_CONNECTED;
	switch (protection.level) {
		case PROTECTION_FULL:
			if (protection.oldDnsOutside) {
				return fill(B_TRANSLATE("Connected to %name%. Reopen the "
					"programs that were open before: they look names up "
					"outside the VPN."), name);
			}
			return fill(B_TRANSLATE("Connected to %name%. All traffic goes "
				"through the VPN."), name);

		case PROTECTION_PARTIAL:
			return fill(B_TRANSLATE("Connected to %name%. Names are still "
				"looked up outside the VPN."), name);

		case PROTECTION_NETWORKS:
			if (profile.fBackendType == VPN_BACKEND_TAILSCALE) {
				return fill(B_TRANSLATE("Connected to %name%. Only your "
					"Tailscale devices are reached through the VPN."), name);
			}
			if (protection.networks.empty()) {
				return fill(B_TRANSLATE("Connected to %name%, but no network "
					"goes through the VPN."), name);
			}
			return fill(B_TRANSLATE("Connected to %name%. Only %what% goes "
				"through the VPN, as the profile asks."), name,
				_NetworksText());

		case PROTECTION_EXPOSED:
			if (connected) {
				return fill(B_TRANSLATE("Connected to %name%, but traffic is "
					"leaving outside the VPN."), name);
			}
			if (IsIdle()) {
				return B_TRANSLATE("The connection was lost. Traffic leaves "
					"without the VPN.");
			}
			return fill(B_TRANSLATE("Connection lost, %name%. Meanwhile "
				"traffic leaves without the VPN."), _RetryText());

		case PROTECTION_BLOCKED:
			if (IsIdle()) {
				return B_TRANSLATE("The connection was lost. Nothing leaves "
					"this computer.");
			}
			return fill(B_TRANSLATE("Connection lost, %name%. Meanwhile "
				"nothing leaves this computer."), _RetryText());

		default:
			break;
	}

	switch (state) {
		case VPN_STATE_CONNECTING:
			return fill(B_TRANSLATE("Connecting to %name%" B_UTF8_ELLIPSIS),
				name);
		case VPN_STATE_AUTHENTICATING:
			if (detail.FindFirst("https://") >= 0)
				return B_TRANSLATE("Finish signing in with your browser.");
			return fill(B_TRANSLATE("Signing in to %name%" B_UTF8_ELLIPSIS),
				name);
		case VPN_STATE_RECONNECTING:
			return fill(B_TRANSLATE("Connection lost, %name%."), _RetryText());
		case VPN_STATE_CONNECTED:
			return fill(B_TRANSLATE("Connected to %name%."), name);
		case VPN_STATE_ERROR:
			if (detail.Length() > 0) {
				return fill(B_TRANSLATE("The connection failed: %name%. "
					"Traffic leaves without a VPN."), detail);
			}
			return B_TRANSLATE("The connection failed. Traffic leaves "
				"without a VPN.");
		default:
			return B_TRANSLATE("Traffic leaves from your own network, without "
				"a VPN.");
	}
}


BString
SessionStatus::Note() const
{
	if (state != VPN_STATE_CONNECTED && !IsIdle()) {
		int32 slash = retryAttempt.FindFirst('/');
		if (slash <= 0)
			return "";
		BString attempt(retryAttempt, slash);
		return fill(B_TRANSLATE("Attempt %name% of %what%"), attempt,
			retryAttempt.String() + slash + 1);
	}
	const BString& ip = IsIdle() ? homeIP : externalIP;
	const BString& where = IsIdle() ? homeCountry : country;
	if (ip.Length() == 0)
		return where;
	BString text = fill(B_TRANSLATE("External IP %name%"), ip);
	if (where.Length() > 0)
		text << " \xc2\xb7 " << where;
	return text;
}


Tone
SessionStatus::GetCheck(Check check, BString& title, BString& text) const
{
	const char* const titles[] = {
		B_TRANSLATE("Traffic"),
		B_TRANSLATE("Names (DNS)"),
		B_TRANSLATE("IPv6"),
		B_TRANSLATE("After a drop")
	};
	title = titles[check];
	text = "\xe2\x80\x94";
	if (!HasSession())
		return TONE_NEUTRAL;

	bool connected = state == VPN_STATE_CONNECTED;
	switch (check) {
		case CHECK_TRAFFIC:
			if (protection.level == PROTECTION_NETWORKS) {
				if (profile.fBackendType == VPN_BACKEND_TAILSCALE) {
					text = B_TRANSLATE("Your Tailscale devices only; the rest "
						"leaves as usual");
				} else {
					text = fill(B_TRANSLATE("Only %name%; the rest leaves as "
						"usual"), _NetworksText());
				}
				return TONE_WARNING;
			}
			if (protection.level == PROTECTION_BLOCKED) {
				text = B_TRANSLATE("Stopped: nothing leaves");
				return TONE_WARNING;
			}
			if (protection.traffic == TRAFFIC_INSIDE) {
				text = B_TRANSLATE("Leaves only through the tunnel");
				return TONE_GOOD;
			}
			if (protection.traffic == TRAFFIC_NOWHERE) {
				text = B_TRANSLATE("Stopped: nothing leaves");
				return TONE_WARNING;
			}
			text = B_TRANSLATE("Leaves outside the VPN");
			return TONE_BAD;

		case CHECK_DNS:
		{
			if (!connected)
				return TONE_NEUTRAL;
			BString servers = joined(protection.dnsServers);
			if (protection.dnsServers.empty()) {
				text = B_TRANSLATE("No server set: names don't work");
				return TONE_WARNING;
			}
			if (protection.dnsInside) {
				if (protection.oldDnsOutside) {
					text = fill(B_TRANSLATE("%name%, through the VPN; "
						"outside it for programs that were already open"), servers);
					return TONE_WARNING;
				}
				text = fill(B_TRANSLATE("%name%, through the VPN"), servers);
				return TONE_GOOD;
			}
			text = fill(B_TRANSLATE("%name%, outside the VPN"), servers);
			return TONE_WARNING;
		}

		case CHECK_IPV6:
			if (!protection.ipv6Outside) {
				text = B_TRANSLATE("Doesn't leave outside the VPN");
				return TONE_GOOD;
			}
			if (protection.level == PROTECTION_NETWORKS) {
				text = B_TRANSLATE("Leaves as usual");
				return TONE_WARNING;
			}
			text = B_TRANSLATE("Leaves outside the VPN");
			return TONE_BAD;

		default:
			if (profile.fReconnect) {
				text = B_TRANSLATE("Connects again, but meanwhile traffic "
					"leaves");
			} else {
				text = B_TRANSLATE("Doesn't connect again, and traffic "
					"leaves");
			}
			return TONE_WARNING;
	}
}
