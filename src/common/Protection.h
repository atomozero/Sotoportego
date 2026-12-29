/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef PROTECTION_H
#define PROTECTION_H


#include <String.h>

#include <vector>

#include "RouteTable.h"
#include "VPNState.h"

class BMessage;


// Says what a VPN session really protects, from the routing table and the DNS
// servers in use rather than from what the backend believes.
//
// The values go over the wire (see kFieldProtection): only append new ones.
enum ProtectionLevel {
	PROTECTION_NONE		= 0,	// no VPN, and nobody expects one
	PROTECTION_FULL		= 1,	// everything goes through the tunnel
	PROTECTION_PARTIAL	= 2,	// all traffic does, but not all name lookups
	PROTECTION_NETWORKS	= 3,	// only some networks do, as the profile asks
	PROTECTION_EXPOSED	= 4,	// traffic leaves although it shouldn't
	PROTECTION_BLOCKED	= 5		// the tunnel is down, and nothing leaves
};

// A short name in English, for the log and the command line tool.
const char* protection_name(ProtectionLevel level);

enum ProtectionTraffic {
	TRAFFIC_OUTSIDE		= 0,	// a default route leads around the tunnel
	TRAFFIC_INSIDE		= 1,	// the only default route is the tunnel's
	TRAFFIC_NOWHERE		= 2		// there is no default route
};


struct Protection {
								Protection();

	// Judges the given table. `servers` are the DNS servers in use, `before`
	// those that a session has put aside.
			void				Look(const std::vector<RouteTable::Route>& ipv4,
									const std::vector<RouteTable::Route>& ipv6,
									const std::vector<BString>& servers,
									const std::vector<BString>& before
										= std::vector<BString>());
	// The same for the system as it is now. False when the table can't be
	// read; nothing is known then, so everything counts as outside.
			bool				LookAtSystem();

	// `wantsAll`: the session is meant to carry all traffic. `expected`: a
	// session was up, and the user didn't end it.
			void				Judge(VPNState state, bool wantsAll,
									bool expected);

			bool				operator==(const Protection& other) const;
			bool				operator!=(const Protection& other) const
									{ return !(*this == other); }

			void				Archive(BMessage& into) const;
			void				Unarchive(const BMessage& from);

			ProtectionLevel		level;
			ProtectionTraffic	traffic;
			bool				dnsInside;
	// libnetwork reads resolv.conf once per program: those opened before the
	// session go on asking the servers of then, and reach them around the
	// tunnel (they mostly are in the local network).
			bool				oldDnsOutside;
			bool				ipv6Outside;	// IPv6 leaves around the tunnel
			std::vector<BString> dnsServers;
			std::vector<BString> networks;		// what the tunnel carries
};


#endif	// PROTECTION_H
