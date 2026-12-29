/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "Protection.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>

#include <File.h>
#include <Message.h>

#include "VPNProtocol.h"


static const char* const kResolvConf
	= "/boot/system/settings/network/resolv.conf";
// See TunnelDns: what was there before the session.
static const char* const kResolvBackup
	= "/boot/system/settings/network/resolv.conf.sotoportego";


const char*
protection_name(ProtectionLevel level)
{
	switch (level) {
		case PROTECTION_FULL:
			return "full";
		case PROTECTION_PARTIAL:
			return "partial";
		case PROTECTION_NETWORKS:
			return "networks";
		case PROTECTION_EXPOSED:
			return "exposed";
		case PROTECTION_BLOCKED:
			return "blocked";
		default:
			return "none";
	}
}


static bool
covers(const RouteTable::Route& route, const uint8* address)
{
	if (route.isDefault)
		return true;
	uint8 network[16];
	if (inet_pton(route.ipv6 ? AF_INET6 : AF_INET, route.destination.String(),
			network) != 1) {
		return false;
	}
	int bits = route.isHost ? (route.ipv6 ? 128 : 32) : route.prefix;
	int bytes = bits / 8;
	if (memcmp(network, address, bytes) != 0)
		return false;
	int rest = bits % 8;
	return rest == 0
		|| ((network[bytes] ^ address[bytes]) & (0xff << (8 - rest)) & 0xff)
			== 0;
}


// The most specific route to the address, or NULL.
static const RouteTable::Route*
find_route(const BString& address, const std::vector<RouteTable::Route>& ipv4,
	const std::vector<RouteTable::Route>& ipv6)
{
	bool isIPv6 = address.FindFirst(':') >= 0;
	uint8 raw[16];
	if (inet_pton(isIPv6 ? AF_INET6 : AF_INET, address.String(), raw) != 1)
		return NULL;

	const std::vector<RouteTable::Route>& routes = isIPv6 ? ipv6 : ipv4;
	const RouteTable::Route* best = NULL;
	int bestBits = -1;
	for (size_t i = 0; i < routes.size(); i++) {
		int bits = routes[i].isHost ? 128 : routes[i].prefix;
		if (bits > bestBits && covers(routes[i], raw)) {
			best = &routes[i];
			bestBits = bits;
		}
	}
	return best;
}


static bool
goes_inside(const BString& address, const std::vector<RouteTable::Route>& ipv4,
	const std::vector<RouteTable::Route>& ipv6)
{
	const RouteTable::Route* route = find_route(address, ipv4, ipv6);
	return route != NULL && RouteTable::IsTunnel(route->iface);
}


static bool
leaves_outside(const BString& address,
	const std::vector<RouteTable::Route>& ipv4,
	const std::vector<RouteTable::Route>& ipv6)
{
	const RouteTable::Route* route = find_route(address, ipv4, ipv6);
	return route != NULL && !RouteTable::IsTunnel(route->iface);
}


static void
read_servers(const char* path, std::vector<BString>& outServers)
{
	BFile file(path, B_READ_ONLY);
	char buffer[4096];
	ssize_t got = file.InitCheck() == B_OK
		? file.Read(buffer, sizeof(buffer) - 1) : -1;
	if (got <= 0)
		return;
	buffer[got] = '\0';

	char* restOfFile = NULL;
	for (char* line = strtok_r(buffer, "\r\n", &restOfFile); line != NULL;
			line = strtok_r(NULL, "\r\n", &restOfFile)) {
		char* rest = NULL;
		const char* word = strtok_r(line, " \t", &rest);
		if (word == NULL || strcmp(word, "nameserver") != 0)
			continue;
		word = strtok_r(NULL, " \t", &rest);
		if (word != NULL)
			outServers.push_back(word);
	}
}


Protection::Protection()
	:
	level(PROTECTION_NONE),
	traffic(TRAFFIC_OUTSIDE),
	dnsInside(false),
	oldDnsOutside(false),
	ipv6Outside(false),
	dnsServers(),
	networks()
{
}


void
Protection::Look(const std::vector<RouteTable::Route>& ipv4,
	const std::vector<RouteTable::Route>& ipv6,
	const std::vector<BString>& servers, const std::vector<BString>& before)
{
	bool inside = false;
	bool outside = false;
	networks.clear();
	std::vector<BString> hosts;
	for (size_t i = 0; i < ipv4.size(); i++) {
		const RouteTable::Route& route = ipv4[i];
		if (route.isDefault) {
			inside = inside || RouteTable::IsTunnel(route.iface);
			outside = outside || !RouteTable::IsTunnel(route.iface);
		} else if (RouteTable::IsTunnel(route.iface)) {
			BString text(route.destination);
			if (route.isHost)
				hosts.push_back(text);
			else {
				text << "/" << route.prefix;
				networks.push_back(text);
			}
		}
	}
	// Beside a network, single addresses are only our own and the DNS servers.
	if (networks.empty() && !inside)
		networks = hosts;
	traffic = outside ? TRAFFIC_OUTSIDE
		: inside ? TRAFFIC_INSIDE : TRAFFIC_NOWHERE;

	ipv6Outside = false;
	for (size_t i = 0; i < ipv6.size(); i++) {
		if (ipv6[i].isDefault && !RouteTable::IsTunnel(ipv6[i].iface))
			ipv6Outside = true;
	}

	dnsServers = servers;
	dnsInside = !servers.empty();
	for (size_t i = 0; i < servers.size(); i++)
		dnsInside = dnsInside && goes_inside(servers[i], ipv4, ipv6);
	oldDnsOutside = false;
	for (size_t i = 0; i < before.size(); i++) {
		oldDnsOutside = oldDnsOutside
			|| leaves_outside(before[i], ipv4, ipv6);
	}
}


bool
Protection::LookAtSystem()
{
	std::vector<RouteTable::Route> ipv4;
	std::vector<RouteTable::Route> ipv6;
	std::vector<BString> servers;
	std::vector<BString> before;
	read_servers(kResolvConf, servers);
	read_servers(kResolvBackup, before);
	if (!RouteTable::Read(false, ipv4) || !RouteTable::Read(true, ipv6)) {
		*this = Protection();
		dnsServers = servers;
		ipv6Outside = true;
		return false;
	}
	Look(ipv4, ipv6, servers, before);
	return true;
}


void
Protection::Judge(VPNState state, bool wantsAll, bool expected)
{
	bool leaves = traffic == TRAFFIC_OUTSIDE || ipv6Outside;
	if (state == VPN_STATE_CONNECTED) {
		if (!wantsAll) {
			level = networks.empty() ? PROTECTION_EXPOSED
				: PROTECTION_NETWORKS;
		} else if (leaves)
			level = PROTECTION_EXPOSED;
		else if (traffic == TRAFFIC_NOWHERE)
			level = PROTECTION_BLOCKED;
		else
			level = dnsInside && !oldDnsOutside ? PROTECTION_FULL
				: PROTECTION_PARTIAL;
	} else if (!expected)
		level = PROTECTION_NONE;
	else
		level = leaves ? PROTECTION_EXPOSED : PROTECTION_BLOCKED;
}


bool
Protection::operator==(const Protection& other) const
{
	return level == other.level && traffic == other.traffic
		&& dnsInside == other.dnsInside
		&& oldDnsOutside == other.oldDnsOutside && ipv6Outside == other.ipv6Outside
		&& dnsServers == other.dnsServers && networks == other.networks;
}


void
Protection::Archive(BMessage& into) const
{
	into.RemoveName(kFieldDnsServer);
	into.RemoveName(kFieldTunnelNetwork);
	into.SetInt32(kFieldProtection, level);
	into.SetInt32(kFieldTraffic, traffic);
	into.SetBool(kFieldDnsInside, dnsInside);
	into.SetBool(kFieldOldDnsOutside, oldDnsOutside);
	into.SetBool(kFieldIPv6Outside, ipv6Outside);
	for (size_t i = 0; i < dnsServers.size(); i++)
		into.AddString(kFieldDnsServer, dnsServers[i]);
	for (size_t i = 0; i < networks.size(); i++)
		into.AddString(kFieldTunnelNetwork, networks[i]);
}


void
Protection::Unarchive(const BMessage& from)
{
	*this = Protection();
	level = (ProtectionLevel)from.GetInt32(kFieldProtection, PROTECTION_NONE);
	traffic = (ProtectionTraffic)from.GetInt32(kFieldTraffic, TRAFFIC_OUTSIDE);
	dnsInside = from.GetBool(kFieldDnsInside, false);
	oldDnsOutside = from.GetBool(kFieldOldDnsOutside, false);
	ipv6Outside = from.GetBool(kFieldIPv6Outside, false);
	BString text;
	for (int32 i = 0; from.FindString(kFieldDnsServer, i, &text) == B_OK; i++)
		dnsServers.push_back(text);
	for (int32 i = 0; from.FindString(kFieldTunnelNetwork, i, &text) == B_OK;
			i++) {
		networks.push_back(text);
	}
}
