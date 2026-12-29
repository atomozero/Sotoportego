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
// any time, so the owner has to call Remove() again and again.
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

	// Notes the route that keeps the VPN server outside of the tunnel, so that
	// it goes away as well after a crash.
			void				SetServerRoutes(
									const std::vector<BString>& addresses,
									const BString& gateway,
									const BString& iface);

	// Puts everything back that was taken out.
			void				Restore();

	// The tunnel of the session, so that a crash doesn't leave it behind.
			void				SetTunnel(const BString& iface);

	// The interface whose default route Remove() took out since the last call,
	// or an empty string.
			BString				TakeRemoved();

	// Finds the gateway to reach the VPN server through. The given one is kept
	// for as long as its network is connected. When another one has to be
	// used, it replaces the given one and the result is true.
			bool				UpdateGateway(BString& gateway,
									BString& iface) const;

	// Undoes what a previous daemon left behind when it died.
	static	void				RecoverIfCrashed();

private:
	typedef std::vector<TunDevice::DefaultRoute> RouteList;

			void				_Remember(const RouteList& routes);
			bool				_Save() const;
	static	void				_PutBack(const RouteList& routes);
	static	status_t			_FilePath(BPath& path);

			RouteList			fRemoved;
			std::vector<BString>	fServerAddresses;
			BString				fServerGateway;
			BString				fServerIface;
			BString				fTunnel;
			BString				fLastRemoved;
};


#endif	// CARRIER_ROUTES_H
