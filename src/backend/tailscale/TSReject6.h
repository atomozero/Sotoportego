/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef TS_REJECT6_H
#define TS_REJECT6_H


#include <SupportDefs.h>


namespace ts {

// Control gives every node an IPv6 tailnet address (fd7a:115c:a1e0::/48) and
// peers see it, but the Haiku data plane is IPv4-only. A peer that tries the
// IPv6 address first -- macOS does when you `ssh <name>` -- would otherwise
// wait for its connect timeout before falling back to IPv4. So instead of
// dropping an inbound IPv6 packet we answer it with an immediate refusal:
//   TCP (not itself a RST) -> TCP RST     (connect fails: connection refused)
//   UDP                    -> ICMPv6 destination unreachable, port unreachable
// Anything else (ICMPv6, extension headers, malformed) gets no answer.
//
// `pkt` is the decrypted IPv6 packet. Writes the reply packet to `out` and
// returns its length, or 0 when there is nothing to send.
size_t BuildIPv6Reject(const uint8* pkt, size_t len, uint8* out,
	size_t outCapacity);

}	// namespace ts


#endif	// TS_REJECT6_H
