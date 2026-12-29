/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef RESOLVER_H
#define RESOLVER_H


// Makes the next lookup of this process use the DNS servers of now.
//
// libnetwork reads resolv.conf once and keeps what it found for as long as the
// program runs. The daemon outlives many connections, so without this it would
// ask the servers of a VPN that is gone, or those of the network outside while
// a VPN is up. Call it before gethostbyname() and getaddrinfo().
void refresh_resolver();


#endif	// RESOLVER_H
