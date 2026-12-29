/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "OpenVPNOptions.h"

#include <stdio.h>


static int sFailures = 0;


static void
compare(const char* what, const std::vector<std::string>& found,
	const char* expected)
{
	std::string list;
	for (size_t i = 0; i < found.size(); i++)
		list += (i > 0 ? " " : "") + found[i];
	bool ok = list == expected;
	printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) {
		printf("      expected: %s\n      got:      %s\n", expected,
			list.c_str());
		sFailures++;
	}
}


static void
check(const char* what, const OpenVPNOptions& options, const char* expected)
{
	compare(what, options.DnsServers(), expected);
}


// The networks of a session, or "all", and the other end of the tunnel.
static void
check_routes(const char* what, const OpenVPNOptions& options,
	const char* expected)
{
	std::vector<std::string> found = options.Networks();
	if (options.WantsAll())
		found.assign(1, "all");
	found.push_back("peer=" + options.Peer());
	compare(what, found, expected);
}


int
main()
{
	const std::string kPush = "2026-12-28 19:11:44 PUSH: Received control "
		"message: 'PUSH_REPLY,";

	OpenVPNOptions dns;
	check("nothing yet", dns, "");
	dns.ScanLogLine(kPush + "redirect-gateway def1,dhcp-option DNS 10.8.0.1,"
		"dhcp-option DNS 10.8.0.2,route-gateway 10.8.0.1,ping 10'");
	check("two servers", dns, "10.8.0.1 10.8.0.2");
	dns.ScanLogLine("2026-12-28 19:11:44 OPTIONS IMPORT: --ip-win32 and/or "
		"--dhcp-option options modified");
	check("another line changes nothing", dns, "10.8.0.1 10.8.0.2");
	dns.ScanLogLine(kPush + "dhcp-option DNS 10.9.0.1,peer-id 0'");
	check("a new push replaces the servers", dns, "10.9.0.1");
	dns.ScanLogLine(kPush + "route-gateway 10.8.0.1'");
	check("a push without servers", dns, "");

	dns.ScanLogLine(kPush + "dhcp-option DNS 10.8.0.1,push-continuation 2'");
	dns.ScanLogLine(kPush + "dhcp-option DNS 10.8.0.2,push-continuation 1'");
	check("a push in two messages", dns, "10.8.0.1 10.8.0.2");
	dns.ScanLogLine(kPush + "dhcp-option DNS 10.7.0.1'");
	check("the push after it", dns, "10.7.0.1");

	dns.ScanLogLine(kPush + "dhcp-option DOMAIN example.com,dhcp-option WINS "
		"10.8.0.9,dhcp-option DNS6 2001:db8::1'");
	check("other options, IPv6", dns, "2001:db8::1");
	dns.ScanLogLine(kPush + "dns server 0 address 10.8.0.3 10.8.0.4:53 "
		"[2001:db8::2]:53,dns search-domains example.com'");
	check("the newer form", dns, "10.8.0.3 10.8.0.4 2001:db8::2");

	dns.ScanLogLine(kPush + "dhcp-option DNS 10.8.0.1,dhcp-option DNS "
		"10.8.0.2'");
	dns.ScanLogLine("Pushed option removed by filter: 'dhcp-option DNS "
		"10.8.0.1'");
	check("a filtered option", dns, "10.8.0.2");

	dns.Clear();
	dns.ScanProfile("client\r\nremote dns.example.com 1194\r\n"
		"dhcp-option DNS 9.9.9.9\r\n# dhcp-option DNS 1.1.1.1\r\n");
	check("the profile", dns, "9.9.9.9");
	dns.ScanLogLine(kPush + "dhcp-option DNS 10.8.0.1'");
	check("the server comes first", dns, "10.8.0.1 9.9.9.9");
	dns.ScanLogLine(kPush);
	dns.ScanLogLine("Pushed option removed by filter: '");
	check("cut lines", dns, "9.9.9.9");

	OpenVPNOptions routes;
	routes.ScanProfile("client\nremote vpn.example.com 1194\n");
	routes.ScanLogLine(kPush + "route 10.20.0.0 255.255.0.0,route "
		"192.168.7.9,route-gateway 10.8.0.1,topology subnet,ifconfig "
		"10.8.0.2 255.255.255.0,peer-id 0'");
	check_routes("some networks", routes,
		"10.8.0.0/24 10.20.0.0/16 192.168.7.9/32 peer=10.8.0.1");
	routes.ScanLogLine(kPush + "route 10.8.0.1,topology net30,ifconfig "
		"10.8.0.6 10.8.0.5'");
	check_routes("without a subnet topology", routes,
		"10.8.0.5/32 10.8.0.1/32 peer=10.8.0.5");
	routes.ScanLogLine(kPush + "redirect-gateway def1 bypass-dhcp,"
		"route-gateway 10.8.0.1'");
	check_routes("everything", routes, "all peer=10.8.0.1");
	routes.ScanLogLine(kPush + "redirect-gateway ipv6 !ipv4,route 10.9.0.0 "
		"255.255.255.0,route-gateway 10.8.0.1'");
	check_routes("only IPv6", routes, "10.9.0.0/24 peer=10.8.0.1");
	routes.ScanLogLine(kPush + "route 10.9.0.0 255.255.255.0 net_gateway,"
		"route files.example.com,route 10.9.1.0 255.0.255.0'");
	check_routes("routes to leave out", routes, "peer=");
	routes.ScanLogLine(kPush + "route 0.0.0.0 128.0.0.0,route 128.0.0.0 "
		"128.0.0.0'");
	check_routes("the two halves", routes, "0.0.0.0/1 128.0.0.0/1 peer=");

	routes.Clear();
	routes.ScanProfile("client\n\troute-nopull\nroute 10.30.0.0 255.255.0.0\n"
		"<ca>\nredirect-gateway def1\n</ca>\n;redirect-gateway def1\n");
	routes.ScanLogLine(kPush + "redirect-gateway def1,route 10.20.0.0 "
		"255.255.0.0,dhcp-option DNS 10.8.0.1,route-gateway 10.8.0.1'");
	check_routes("the profile refuses the routes", routes,
		"10.30.0.0/16 peer=10.8.0.1");
	check("and the DNS servers", routes, "");
	routes.Clear();
	routes.ScanProfile("client\n<connection>\nremote a 1\n</connection>\n"
		"redirect-gateway def1\n");
	check_routes("the profile wants everything", routes, "all peer=");

	printf("%d failure(s)\n", sFailures);
	return sFailures == 0 ? 0 : 1;
}
