/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef TUNNEL_DNS_H
#define TUNNEL_DNS_H


#include <String.h>

#include <vector>


// Points the resolver of the system at the DNS servers of the VPN, for as long
// as a full tunnel is up. What was in resolv.conf before is kept in a file next
// to it, so that it survives a crash of the daemon.
namespace TunnelDns {

typedef std::vector<BString> ServerList;

// Appends the IPv4 addresses of a list such as "10.2.0.1, ::1". The tunnels
// can't carry IPv6, so those servers would not be reachable.
void	ParseServers(const char* list, ServerList& outServers);

// Makes these the only DNS servers. Cheap when they already are: call it again
// from time to time, because something else may have written the file. Does
// nothing for an empty list. False when the file could not be written.
bool	Set(const ServerList& servers);

// Brings the previous servers back, also those of a session that crashed. Does
// nothing when Set() wasn't called.
void	Restore();

}	// namespace TunnelDns


// Shown with "Connected" when a full tunnel comes without a DNS server.
#define kNoVpnDnsDetail "the VPN names no DNS server, so names are looked up " \
	"outside of it"


#endif	// TUNNEL_DNS_H
