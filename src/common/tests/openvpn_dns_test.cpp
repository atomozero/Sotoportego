/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "OpenVPNDns.h"

#include <stdio.h>


static int sFailures = 0;


static void
check(const char* what, const OpenVPNDns& dns, const char* expected)
{
	std::vector<std::string> servers = dns.Servers();
	std::string list;
	for (size_t i = 0; i < servers.size(); i++)
		list += (i > 0 ? " " : "") + servers[i];
	bool ok = list == expected;
	printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) {
		printf("      expected: %s\n      got:      %s\n", expected,
			list.c_str());
		sFailures++;
	}
}


int
main()
{
	const std::string kPush = "2026-12-28 19:11:44 PUSH: Received control "
		"message: 'PUSH_REPLY,";

	OpenVPNDns dns;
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

	printf("%d failure(s)\n", sFailures);
	return sFailures == 0 ? 0 : 1;
}
