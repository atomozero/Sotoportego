/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef CARRIER_ROUTES_H
#define CARRIER_ROUTES_H


#include <vector>

#include <Path.h>
#include <String.h>

#include "TunDevice.h"


// Keeps the default routes of the physical interfaces out of the routing table
// while a full tunnel is up, and puts them back afterwards.
//
// A machine can have several of them: one per network connection, and one for
// IPv6, which Haiku's tun can't carry. Each one left in the table is a way
// around the tunnel, and DHCP or a router advertisement can put one back at
// any time, so the owner has to call Remove() again every few seconds.
//
// What was taken out is also kept in a file, written before the table is
// changed: after a crash of the daemon RecoverIfCrashed() puts it back.
class CarrierRoutes {
public:
								CarrierRoutes();

	// Takes every default route that isn't on a tunnel out of the table.
	// Returns false when one of them is still there afterwards, or when the
	// table can't be read.
			bool				Remove(bool ipv4, bool ipv6);

	// Adds `route` to what Restore() puts back, without touching the table.
			void				Remember(const TunDevice::DefaultRoute& route);

	// Puts everything back that was taken out.
			void				Restore();

	// The IPv4 gateway of the carrier: the first one taken out. Returns false
	// when there is none.
			bool				Gateway(BString& gateway, BString& iface) const;

	// Undoes what a previous daemon left behind when it died.
	static	void				RecoverIfCrashed();

private:
	typedef std::vector<TunDevice::DefaultRoute> RouteList;

			void				_Remember(const RouteList& routes);
			bool				_Save() const;
	static	void				_PutBack(const RouteList& routes);
	static	status_t			_FilePath(BPath& path);

			RouteList			fRemoved;
};


#endif	// CARRIER_ROUTES_H
