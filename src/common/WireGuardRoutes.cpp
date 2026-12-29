/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "WireGuardRoutes.h"

#include <stdlib.h>


static void
add_route(std::vector<AllowedRoute>& routes, const BString& net, int prefix)
{
	unsigned int m = (prefix == 0) ? 0 : (0xFFFFFFFFu << (32 - prefix));
	AllowedRoute c;
	c.net = net;
	c.mask.SetToFormat("%u.%u.%u.%u", (m >> 24) & 0xFF, (m >> 16) & 0xFF,
		(m >> 8) & 0xFF, m & 0xFF);
	c.isDefault = prefix == 0;
	routes.push_back(c);
}


void
WireGuardRoutes::ParseAllowedIPs(const BString& allowed,
	std::vector<AllowedRoute>& outV4, std::vector<BString>& skippedV6)
{
	bool lowerHalf = false;
	bool upperHalf = false;
	int32 start = 0;
	while (start <= allowed.Length()) {
		int32 comma = allowed.FindFirst(',', start);
		int32 end = (comma < 0) ? allowed.Length() : comma;
		BString token;
		allowed.CopyInto(token, start, end - start);
		token.Trim();
		start = end + 1;
		if (token.Length() == 0)
			continue;
		// IPv6 (contains ':'): can't be routed through Haiku's tun (no
		// AF_INET6). Record it so the caller can warn rather than drop silently.
		if (token.FindFirst(':') >= 0) {
			skippedV6.push_back(token);
			continue;
		}

		BString net = token;
		int prefix = 32;
		int32 slash = token.FindFirst('/');
		if (slash >= 0) {
			net.Truncate(slash);
			BString p;
			token.CopyInto(p, slash + 1, token.Length() - slash - 1);
			prefix = atoi(p.String());
		}
		net.Trim();
		if (net.Length() == 0 || prefix < 0 || prefix > 32)
			continue;

		if (prefix == 0)
			net = "0.0.0.0";
		if (net == "0.0.0.0" && prefix == 1)
			lowerHalf = true;
		if (net == "128.0.0.0" && prefix == 1)
			upperHalf = true;

		if (net == "0.0.0.0" && prefix > 0) {
			// Haiku's `route` takes every route to 0.0.0.0 for the default
			// one, whatever its netmask. Cover the same range with networks
			// that begin elsewhere; only 0.0.0.0/8 is left out, and nobody
			// can have an address in there.
			for (int p = 8; p > prefix; p--) {
				BString part;
				part.SetToFormat("%u.0.0.0", 1u << (8 - p));
				add_route(outV4, part, p);
			}
			continue;
		}
		add_route(outV4, net, prefix);
	}

	// "0.0.0.0/1, 128.0.0.0/1" is another way to ask for everything.
	if (lowerHalf && upperHalf) {
		outV4.clear();
		add_route(outV4, "0.0.0.0", 0);
	}
}
