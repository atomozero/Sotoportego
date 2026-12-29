/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "RouteTable.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <unistd.h>


// How often to try again when the table grew between the two requests.
static const int kReadAttempts = 4;


// Copies the address of `from` as text and as raw bytes. A missing address, or
// one too short to hold anything, counts as all zeros.
static void
read_address(const sockaddr* from, bool ipv6, uint8 (&raw)[16], BString& text)
{
	memset(raw, 0, sizeof(raw));
	if (from != NULL) {
		if (ipv6 && from->sa_len >= sizeof(sockaddr_in6)) {
			sockaddr_in6 address;
			memcpy(&address, from, sizeof(address));
			memcpy(raw, &address.sin6_addr, 16);
		} else if (!ipv6 && from->sa_len >= 8) {
			sockaddr_in address;
			memcpy(&address, from, 8);
			memcpy(raw, &address.sin_addr, 4);
		}
	}
	char buffer[INET6_ADDRSTRLEN];
	if (inet_ntop(ipv6 ? AF_INET6 : AF_INET, raw, buffer, sizeof(buffer))
			!= NULL) {
		text = buffer;
	}
}


static bool
all_bytes(const uint8* raw, size_t length, uint8 value)
{
	for (size_t i = 0; i < length; i++) {
		if (raw[i] != value)
			return false;
	}
	return true;
}


static void
parse_table(const uint8* buffer, size_t size, bool ipv6,
	std::vector<RouteTable::Route>& outRoutes)
{
	// Each entry is the interface name, a route_entry and the addresses that
	// its pointers lead to. The entries aren't aligned, so copy them.
	const size_t kBaseSize = IF_NAMESIZE + sizeof(route_entry);
	const size_t addressLength = ipv6 ? 16 : 4;
	size_t offset = 0;
	while (offset + kBaseSize <= size) {
		char name[IF_NAMESIZE + 1];
		memcpy(name, buffer + offset, IF_NAMESIZE);
		name[IF_NAMESIZE] = '\0';
		route_entry entry;
		memcpy(&entry, buffer + offset + IF_NAMESIZE, sizeof(entry));

		RouteTable::Route route;
		route.iface = name;
		route.ipv6 = ipv6;
		uint8 destination[16], mask[16], gateway[16];
		BString unused;
		read_address(entry.destination, ipv6, destination, route.destination);
		read_address(entry.mask, ipv6, mask, unused);
		if ((entry.flags & RTF_GATEWAY) != 0 && entry.gateway != NULL)
			read_address(entry.gateway, ipv6, gateway, route.gateway);

		route.isHost = (entry.flags & RTF_HOST) != 0
			|| (entry.mask != NULL && all_bytes(mask, addressLength, 0xff));
		while (route.prefix < (int)addressLength * 8
				&& (mask[route.prefix / 8] & (0x80 >> route.prefix % 8)) != 0) {
			route.prefix++;
		}
		if (route.isHost)
			route.prefix = addressLength * 8;
		route.isDefault = !route.isHost
			&& all_bytes(destination, addressLength, 0)
			&& all_bytes(mask, addressLength, 0);
		outRoutes.push_back(route);

		offset += kBaseSize;
		if (entry.destination != NULL)
			offset += entry.destination->sa_len;
		if (entry.mask != NULL)
			offset += entry.mask->sa_len;
		if (entry.gateway != NULL)
			offset += entry.gateway->sa_len;
	}
}


bool
RouteTable::Read(bool ipv6, std::vector<Route>& outRoutes)
{
	outRoutes.clear();
	int fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		// Without the protocol there are no routes of it either.
		return ipv6 && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT);
	}

	bool ok = false;
	for (int i = 0; i < kReadAttempts && !ok; i++) {
		ifconf config;
		memset(&config, 0, sizeof(config));
		if (ioctl(fd, SIOCGRTSIZE, &config, sizeof(config)) < 0)
			break;
		size_t size = (size_t)config.ifc_value;
		if (size == 0) {
			ok = true;
			break;
		}

		// The kernel doesn't tell how much it filled in: with the zeros, an
		// entry that went away meanwhile ends the list below.
		uint8* buffer = (uint8*)calloc(1, size);
		if (buffer == NULL)
			break;
		config.ifc_len = size;
		config.ifc_buf = buffer;
		if (ioctl(fd, SIOCGRTTABLE, &config, sizeof(config)) == 0) {
			parse_table(buffer, size, ipv6, outRoutes);
			while (!outRoutes.empty() && outRoutes.back().iface.Length() == 0)
				outRoutes.pop_back();
			ok = true;
		}
		free(buffer);
	}
	close(fd);
	return ok;
}


bool
RouteTable::HasDefault()
{
	for (int family = 0; family < 2; family++) {
		std::vector<Route> routes;
		if (!Read(family == 1, routes))
			continue;
		for (size_t i = 0; i < routes.size(); i++) {
			if (routes[i].isDefault)
				return true;
		}
	}
	return false;
}


bool
RouteTable::HasLink(const char* iface)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return false;
	ifreq request;
	memset(&request, 0, sizeof(request));
	strlcpy(request.ifr_name, iface, sizeof(request.ifr_name));
	bool ok = ioctl(fd, SIOCGIFFLAGS, &request, sizeof(request)) == 0;
	close(fd);
	const int kConnected = IFF_UP | IFF_LINK;
	return ok && (request.ifr_flags & kConnected) == kConnected;
}


bool
RouteTable::IsTunnel(const BString& iface)
{
	return iface.StartsWith("tun/") || iface.StartsWith("/dev/tun/");
}
