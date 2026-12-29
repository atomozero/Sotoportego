/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "CarrierRoutes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <Directory.h>
#include <File.h>
#include <FindDirectory.h>
#include <Message.h>
#include <OS.h>

#include "RouteTable.h"


// The boot time changes a bit when the clock is set.
static const bigtime_t kBootTimeTolerance = 120LL * 1000000;


static bool
same_route(const TunDevice::DefaultRoute& a, const TunDevice::DefaultRoute& b)
{
	return a.ipv6 == b.ipv6 && a.iface == b.iface && a.gateway == b.gateway;
}


static bool
contains(const std::vector<TunDevice::DefaultRoute>& routes,
	const TunDevice::DefaultRoute& route)
{
	for (size_t i = 0; i < routes.size(); i++) {
		if (same_route(routes[i], route))
			return true;
	}
	return false;
}


static bigtime_t
boot_time()
{
	system_info info;
	if (get_system_info(&info) != B_OK)
		return 0;
	return info.boot_time;
}


CarrierRoutes::CarrierRoutes()
	:
	fRemoved(),
	fServerAddresses(),
	fServerGateway(),
	fServerIface(),
	fTunnel(),
	fLastRemoved()
{
}


bool
CarrierRoutes::Remove(bool ipv4, bool ipv6)
{
	RouteList table;
	if (!TunDevice::ListDefaultRoutes(table, ipv4, ipv6))
		return false;

	RouteList found;
	for (size_t i = 0; i < table.size(); i++) {
		if (!TunDevice::IsTunInterface(table[i].iface))
			found.push_back(table[i]);
	}
	if (found.empty())
		return true;

	_Remember(found);
	fLastRemoved = found[0].iface;
	for (size_t i = 0; i < found.size(); i++)
		TunDevice::DeleteDefaultRoute(found[i]);

	// `route` reports success even when the kernel refused, so look again.
	if (!TunDevice::ListDefaultRoutes(table, ipv4, ipv6))
		return false;
	bool clean = true;
	for (size_t i = 0; i < table.size(); i++) {
		if (TunDevice::IsTunInterface(table[i].iface))
			continue;
		fprintf(stderr, "[routes] default route still around the tunnel: "
			"gw=%s iface=%s\n", table[i].gateway.String(),
			table[i].iface.String());
		clean = false;
	}
	return clean;
}


void
CarrierRoutes::SetServerRoutes(const std::vector<BString>& addresses,
	const BString& gateway, const BString& iface)
{
	fServerAddresses = addresses;
	fServerGateway = gateway;
	fServerIface = iface;
	_Save();
}


void
CarrierRoutes::SetTunnel(const BString& iface)
{
	fTunnel = iface;
	_Save();
}


BString
CarrierRoutes::TakeRemoved()
{
	BString iface(fLastRemoved);
	fLastRemoved = "";
	return iface;
}


void
CarrierRoutes::Restore()
{
	if (!fRemoved.empty())
		_PutBack(fRemoved);
	fRemoved.clear();
	fServerAddresses.clear();
	fTunnel = "";
	fLastRemoved = "";

	BPath path;
	if (_FilePath(path) == B_OK)
		unlink(path.Path());
}


bool
CarrierRoutes::UpdateGateway(BString& gateway, BString& iface) const
{
	const TunDevice::DefaultRoute* other = NULL;
	for (size_t i = 0; i < fRemoved.size(); i++) {
		const TunDevice::DefaultRoute& route = fRemoved[i];
		if (route.ipv6 || route.gateway.Length() == 0
				|| !RouteTable::HasLink(route.iface.String())) {
			continue;
		}
		if (route.gateway == gateway && route.iface == iface)
			return false;
		if (other == NULL)
			other = &route;
	}
	if (other == NULL)
		return false;
	gateway = other->gateway;
	iface = other->iface;
	return true;
}


/*static*/ void
CarrierRoutes::RecoverIfCrashed()
{
	BPath path;
	if (_FilePath(path) != B_OK)
		return;
	BFile file(path.Path(), B_READ_ONLY);
	if (file.InitCheck() != B_OK)
		return;

	BMessage record;
	int64 bootTime = 0;
	if (record.Unflatten(&file) == B_OK
		&& record.FindInt64("bootTime", &bootTime) == B_OK
		&& llabs(bootTime - boot_time()) < kBootTimeTolerance) {
		// Nobody reads from a tunnel of the dead daemon any more.
		RouteList table;
		if (TunDevice::ListDefaultRoutes(table, true, true)) {
			for (size_t i = 0; i < table.size(); i++) {
				if (!TunDevice::IsTunInterface(table[i].iface))
					continue;
				TunDevice::DeleteDefaultRoute(table[i]);
				const char* const argv[] = {
					"ifconfig", "--delete", table[i].iface.String(), NULL
				};
				TunDevice::RunIfconfig(argv, true);
			}
		}

		BString tunnel;
		if (record.FindString("tunnel", &tunnel) == B_OK
				&& TunDevice::IsTunInterface(tunnel)) {
			const char* const argv[] = {
				"ifconfig", "--delete", tunnel.String(), NULL
			};
			TunDevice::RunIfconfig(argv, true);
		}

		RouteList routes;
		TunDevice::DefaultRoute route;
		for (int32 i = 0; record.FindString("iface", i, &route.iface) == B_OK
				&& record.FindString("gateway", i, &route.gateway) == B_OK
				&& record.FindBool("ipv6", i, &route.ipv6) == B_OK; i++) {
			routes.push_back(route);
		}
		printf("[routes] putting back %d default route(s) of a session that "
			"crashed\n", (int)routes.size());
		_PutBack(routes);

		BString address, gateway, iface;
		if (record.FindString("serverGateway", &gateway) == B_OK
				&& record.FindString("serverIface", &iface) == B_OK) {
			for (int32 i = 0; record.FindString("serverAddress", i, &address)
					== B_OK; i++) {
				if (TunDevice::HasHostRoute(address, gateway, iface))
					TunDevice::DeleteHostRoute(address, gateway, iface);
			}
		}
	}
	// Otherwise the computer was restarted since: the network was configured
	// from scratch, and the old routes may belong to another place.

	file.Unset();
	unlink(path.Path());
}


void
CarrierRoutes::_Remember(const RouteList& routes)
{
	// A new default on an interface replaces what an earlier call found there:
	// the network changed, and the old gateway is gone.
	RouteList kept;
	for (size_t i = 0; i < fRemoved.size(); i++) {
		bool replaced = false;
		for (size_t j = 0; j < routes.size() && !replaced; j++) {
			replaced = routes[j].ipv6 == fRemoved[i].ipv6
				&& routes[j].iface == fRemoved[i].iface
				&& !contains(routes, fRemoved[i]);
		}
		if (!replaced)
			kept.push_back(fRemoved[i]);
	}
	for (size_t i = 0; i < routes.size(); i++) {
		if (!contains(kept, routes[i]))
			kept.push_back(routes[i]);
	}
	fRemoved = kept;
	_Save();
}


bool
CarrierRoutes::_Save() const
{
	BPath path;
	if (_FilePath(path) != B_OK)
		return false;

	BMessage record;
	record.AddInt64("bootTime", boot_time());
	if (fTunnel.Length() > 0)
		record.AddString("tunnel", fTunnel);
	for (size_t i = 0; i < fRemoved.size(); i++) {
		record.AddString("iface", fRemoved[i].iface);
		record.AddString("gateway", fRemoved[i].gateway);
		record.AddBool("ipv6", fRemoved[i].ipv6);
	}
	for (size_t i = 0; i < fServerAddresses.size(); i++)
		record.AddString("serverAddress", fServerAddresses[i]);
	if (!fServerAddresses.empty()) {
		record.AddString("serverGateway", fServerGateway);
		record.AddString("serverIface", fServerIface);
	}
	BFile file(path.Path(), B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
	status_t status = file.InitCheck();
	if (status == B_OK)
		status = record.Flatten(&file);
	if (status != B_OK) {
		fprintf(stderr, "[routes] could not save the default routes: %s\n",
			strerror(status));
	}
	return status == B_OK;
}


/*static*/ void
CarrierRoutes::_PutBack(const RouteList& routes)
{
	RouteList table;
	bool known = TunDevice::ListDefaultRoutes(table, true, true);
	for (size_t i = 0; i < routes.size(); i++) {
		// An interface that got a new default route meanwhile keeps that one.
		bool present = false;
		for (size_t j = 0; known && !present && j < table.size(); j++) {
			present = table[j].ipv6 == routes[i].ipv6
				&& table[j].iface == routes[i].iface;
		}
		if (!present)
			TunDevice::AddDefaultRoute(routes[i]);
	}
}


/*static*/ status_t
CarrierRoutes::_FilePath(BPath& path)
{
	status_t status = find_directory(B_USER_SETTINGS_DIRECTORY, &path);
	if (status == B_OK)
		status = path.Append("Sotoportego");
	if (status == B_OK)
		status = create_directory(path.Path(), 0755);
	if (status == B_OK)
		status = path.Append("carrier-routes");
	return status;
}
