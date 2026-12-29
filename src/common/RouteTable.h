/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef ROUTE_TABLE_H
#define ROUTE_TABLE_H


#include <String.h>

#include <vector>


// The routing table as the kernel gives it. Reading it this way takes a few
// microseconds, so a watchdog can look often; running `route` and parsing its
// output would start a process each time.
namespace RouteTable {

struct Route {
	Route() : prefix(0), isDefault(false), isHost(false), ipv6(false) {}

	BString	destination;
	BString	gateway;		// empty when the route has no next-hop
	BString	iface;
	int		prefix;			// length of the network part, in bits
	bool	isDefault;		// 0.0.0.0/0 or ::/0
	bool	isHost;			// a single address
	bool	ipv6;
};

// Reads all routes of one address family, in the order of the kernel. False
// when the table could not be read.
bool	Read(bool ipv6, std::vector<Route>& outRoutes);

// Whether any network connection leads to the internet.
bool	HasDefault();

// Whether the interface is up and connected (cable plugged in, Wi-Fi joined).
bool	HasLink(const char* iface);

// Whether `iface` is a slot of the tunnel driver.
bool	IsTunnel(const BString& iface);

}	// namespace RouteTable


#endif	// ROUTE_TABLE_H
