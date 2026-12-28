/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef TUN_DEVICE_H
#define TUN_DEVICE_H


#include <String.h>

#include <vector>


// Shared helpers for Haiku's tunnel device, used by every backend that runs
// over tun/N (OpenVPN today, WireGuard next). Route and DNS management stay
// with the daemon; this is only the device plumbing.
namespace TunDevice {

// Synchronously run `ifconfig <args...>` (argv NULL-terminated) and wait for
// it. Returns true on a zero exit status. When `quiet`, the child's stderr is
// redirected to /dev/null -- what the slot probe wants, since a missing or
// stuck slot is an expected outcome there, not a failure to surface.
bool	RunIfconfig(const char* const argv[], bool quiet = false);

// Find the first free tun/N slot and bring it up with a plain `up` (no
// address). On success fills `outInterface` ("tun/N", for ifconfig/route) and
// `outNode` ("/dev/tun/N", for openvpn's --dev-node) and returns true.
//
// A previous session can leave a slot in a state where `ifconfig up` fails
// until reboot, so we delete-then-up each slot and scan upward until one
// takes. Callers that need an address on the interface assign it afterwards.
bool	ProbeFreeSlot(BString& outInterface, BString& outNode);

// Synchronously run `route <args...>` (argv NULL-terminated). Logs the command
// and its outcome; returns true on a zero exit -- which `route` also gives when
// the kernel refused the change. Used to install and remove the routes that
// steer traffic into a tunnel.
bool	RunRoute(const char* const argv[]);

// Read the current IPv4 default route of the carrier. On success fills `gateway`
// (the next-hop IP) and `iface` (the physical interface it leaves on) and
// returns true. A default route on a tunnel is never the answer.
// Needed to pin a VPN server / WireGuard endpoint to the carrier so its own
// packets don't loop back into the tunnel they carry.
bool	DefaultGateway(BString& gateway, BString& iface);

// One default route (0.0.0.0 with netmask 0.0.0.0, or ::/0) as `route` prints
// it. `gateway` is empty when the route has no next-hop.
struct DefaultRoute {
	DefaultRoute() : ipv6(false) {}

	BString	gateway;
	BString	iface;
	bool	ipv6;
};

// Read EVERY IPv4 default route currently in the table, in the order `route`
// prints them. Returns false only when the table could not be read at all
// (`route` failed to run); an empty `outRoutes` with true means "no default".
// Used to verify that a full tunnel really owns the default route -- and that
// nothing (a DHCP renew, a soft restart) has put the carrier's back.
bool	ListDefaultRoutes(std::vector<DefaultRoute>& outRoutes);

// The same for the chosen address families.
bool	ListDefaultRoutes(std::vector<DefaultRoute>& outRoutes, bool ipv4,
			bool ipv6);

// Whether `iface` is a slot of the tunnel driver.
bool	IsTunInterface(const BString& iface);

// Add or remove one default route. The exit status of `route` doesn't tell
// whether the kernel agreed: read the table again when it matters.
void	AddDefaultRoute(const DefaultRoute& route);
void	DeleteDefaultRoute(const DefaultRoute& route);

// Whether the table holds a host route (netmask 255.255.255.255) to `dest`.
// Returns false when it doesn't or when the table could not be read; `known`
// tells the two apart.
bool	HasHostRoute(const BString& dest, bool* known = NULL);

}	// namespace TunDevice


#endif	// TUN_DEVICE_H
