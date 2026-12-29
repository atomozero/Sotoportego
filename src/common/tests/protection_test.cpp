/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "Protection.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


static int sFailures = 0;


// "destination/prefix gateway interface", as in the output of `route`.
static RouteTable::Route
parse_route(const char* text)
{
	char destination[64], gateway[64], iface[64];
	int prefix = 0;
	sscanf(text, "%63[^/]/%d %63s %63s", destination, &prefix, gateway, iface);
	RouteTable::Route route;
	route.destination = destination;
	route.gateway = strcmp(gateway, "-") == 0 ? "" : gateway;
	route.iface = iface;
	route.prefix = prefix;
	route.ipv6 = strchr(destination, ':') != NULL;
	route.isHost = prefix == (route.ipv6 ? 128 : 32);
	route.isDefault = prefix == 0;
	return route;
}


static void
check(const char* what, const char* const* table, const char* dns,
	VPNState state, bool wantsAll, bool expected, const char* result,
	const char* before = "")
{
	std::vector<RouteTable::Route> ipv4, ipv6;
	for (; *table != NULL; table++) {
		RouteTable::Route route = parse_route(*table);
		(route.ipv6 ? ipv6 : ipv4).push_back(route);
	}
	std::vector<BString> servers;
	if (dns[0] != '\0')
		servers.push_back(dns);

	std::vector<BString> old;
	if (before[0] != '\0')
		old.push_back(before);

	Protection protection;
	protection.Look(ipv4, ipv6, servers, old);
	protection.Judge(state, wantsAll, expected);
	BString got(protection_name(protection.level));
	got << (protection.dnsInside ? " dns" : "")
		<< (protection.ipv6Outside ? " ipv6" : "")
		<< (protection.oldDnsOutside ? " olddns" : "");
	bool ok = got == result;
	printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) {
		printf("      expected: %s\n      got:      %s\n", result,
			got.String());
		sFailures++;
	}
}


int
main()
{
	const char* const kLan = "10.0.2.0/24 - /dev/net/virtio/0";
	const char* const kDefault = "0.0.0.0/0 10.0.2.2 /dev/net/virtio/0";
	const char* const kDefault6 = "::/0 fe80::2 /dev/net/virtio/0";
	const char* const kTunnel = "0.0.0.0/0 10.8.0.1 tun/0";
	const char* const kTunnelDns = "10.8.0.1/32 10.8.0.1 tun/0";
	const char* const kNetwork = "10.20.0.0/16 10.8.0.1 tun/0";
	const char* const kServer = "172.28.44.12/32 10.0.2.2 /dev/net/virtio/0";

	const char* const plain[] = {kLan, kDefault, kDefault6, NULL};
	check("no session", plain, "10.0.2.3", VPN_STATE_DISCONNECTED, false,
		false, "none ipv6");
	check("connecting", plain, "10.0.2.3", VPN_STATE_CONNECTING, true, false,
		"none ipv6");
	check("dropped", plain, "10.0.2.3", VPN_STATE_ERROR, true, true,
		"exposed ipv6");
	check("connected without routes", plain, "10.0.2.3", VPN_STATE_CONNECTED,
		true, true, "exposed ipv6");
	check("some networks without routes", plain, "10.0.2.3",
		VPN_STATE_CONNECTED, false, true, "exposed ipv6");

	const char* const full[] = {kLan, kTunnel, kTunnelDns, kServer, NULL};
	check("everything", full, "10.8.0.1", VPN_STATE_CONNECTED, true, true,
		"full dns");
	check("DNS server of the LAN", full, "10.0.2.3", VPN_STATE_CONNECTED, true,
		true, "partial");
	check("public DNS server", full, "9.9.9.9", VPN_STATE_CONNECTED, true,
		true, "full dns");
	check("no DNS server", full, "", VPN_STATE_CONNECTED, true, true,
		"partial");
	check("old DNS server in the LAN", full, "10.8.0.1", VPN_STATE_CONNECTED,
		true, true, "partial dns olddns", "10.0.2.3");
	check("old DNS server on the internet", full, "10.8.0.1",
		VPN_STATE_CONNECTED, true, true, "full dns", "9.9.9.9");
	check("old IPv6 DNS server, no way to it", full, "10.8.0.1",
		VPN_STATE_CONNECTED, true, true, "full dns", "fec0::3");
	check("tunnel down, routes kept", full, "10.8.0.1", VPN_STATE_RECONNECTING,
		true, true, "blocked dns");

	const char* const back[] = {kLan, kTunnel, kDefault, NULL};
	check("a default route came back", back, "10.8.0.1", VPN_STATE_CONNECTED,
		true, true, "exposed dns");
	const char* const back6[] = {kLan, kTunnel, kDefault6, NULL};
	check("an IPv6 one came back", back6, "10.8.0.1", VPN_STATE_CONNECTED,
		true, true, "exposed dns ipv6");
	const char* const nothing[] = {kLan, NULL};
	check("no default route at all", nothing, "10.0.2.3", VPN_STATE_CONNECTED,
		true, true, "blocked");

	const char* const some[] = {kLan, kDefault, kNetwork, NULL};
	check("some networks", some, "10.0.2.3", VPN_STATE_CONNECTED, false, true,
		"networks");
	check("some networks, DNS in one of them", some, "10.20.1.1",
		VPN_STATE_CONNECTED, false, true, "networks dns");
	check("just outside of it", some, "10.21.0.1", VPN_STATE_CONNECTED, false,
		true, "networks");

	printf("%d failure(s)\n", sFailures);
	return sFailures == 0 ? 0 : 1;
}
