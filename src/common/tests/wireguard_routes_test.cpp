/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "WireGuardRoutes.h"

#include <stdio.h>


static int sFailures = 0;


static void
check(const char* allowed, const char* expected, bool full)
{
	std::vector<AllowedRoute> routes;
	std::vector<BString> ipv6;
	WireGuardRoutes::ParseAllowedIPs(allowed, routes, ipv6);

	BString got;
	bool isFull = false;
	for (size_t i = 0; i < routes.size(); i++) {
		got << (i > 0 ? " " : "") << routes[i].net << "/" << routes[i].mask;
		isFull = isFull || routes[i].isDefault;
	}
	bool ok = got == expected && isFull == full;
	printf("%s  '%s'\n", ok ? "PASS" : "FAIL", allowed);
	if (!ok) {
		printf("      expected: %s (full: %d)\n      got:      %s (full: %d)\n",
			expected, full, got.String(), isFull);
		sFailures++;
	}
}


int
main()
{
	check("0.0.0.0/0", "0.0.0.0/0.0.0.0", true);
	check("0.0.0.0/0, ::/0", "0.0.0.0/0.0.0.0", true);
	check("10.1.2.3/0", "0.0.0.0/0.0.0.0", true);
	check("0.0.0.0/1, 128.0.0.0/1", "0.0.0.0/0.0.0.0", true);
	check("128.0.0.0/1, ::/1, 0.0.0.0/1, 8000::/1", "0.0.0.0/0.0.0.0", true);
	check("10.2.0.0/16, 192.168.7.1", "10.2.0.0/255.255.0.0 "
		"192.168.7.1/255.255.255.255", false);
	check("128.0.0.0/1", "128.0.0.0/128.0.0.0", false);
	// `route` can't express 0.0.0.0 with a netmask
	check("0.0.0.0/5", "1.0.0.0/255.0.0.0 2.0.0.0/254.0.0.0 "
		"4.0.0.0/252.0.0.0", false);
	check("0.0.0.0/8", "", false);
	check("::/0", "", false);
	check("", "", false);
	printf("%d failure(s)\n", sFailures);
	return sFailures > 0 ? 1 : 0;
}
