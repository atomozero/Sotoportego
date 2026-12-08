/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "TSReject6.h"

#include <string.h>


namespace ts {

static const size_t kIPv6Header = 40;
static const uint8 kProtoTCP = 6;
static const uint8 kProtoUDP = 17;
static const uint8 kProtoICMPv6 = 58;

// An ICMPv6 error must fit in the IPv6 minimum MTU (RFC 4443 2.4(c)).
static const size_t kMinMTU = 1280;

static const uint8 kTcpFIN = 0x01;
static const uint8 kTcpSYN = 0x02;
static const uint8 kTcpRST = 0x04;
static const uint8 kTcpACK = 0x10;


static uint16
load16(const uint8* p)
{
	return (uint16)((p[0] << 8) | p[1]);
}


static uint32
load32(const uint8* p)
{
	return ((uint32)p[0] << 24) | ((uint32)p[1] << 16) | ((uint32)p[2] << 8)
		| (uint32)p[3];
}


static void
store16(uint8* p, uint16 v)
{
	p[0] = (uint8)(v >> 8);
	p[1] = (uint8)v;
}


static void
store32(uint8* p, uint32 v)
{
	p[0] = (uint8)(v >> 24);
	p[1] = (uint8)(v >> 16);
	p[2] = (uint8)(v >> 8);
	p[3] = (uint8)v;
}


// Internet checksum of the upper-layer data plus the IPv6 pseudo-header
// (RFC 8200 8.1) built from the IPv6 header at `ip`.
static uint16
upper_checksum(const uint8* ip, const uint8* data, size_t len, uint8 proto)
{
	uint32 sum = 0;
	for (int i = 8; i < 40; i += 2)		// source and destination addresses
		sum += load16(ip + i);
	sum += (uint32)(len >> 16) + (uint32)(len & 0xffff);
	sum += proto;
	for (size_t i = 0; i + 1 < len; i += 2)
		sum += load16(data + i);
	if (len & 1)
		sum += (uint32)data[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16)~sum;
}


// IPv6 header for a reply to `orig`: addresses swapped.
static void
reply_header(const uint8* orig, uint8* out, size_t payloadLen, uint8 proto)
{
	memset(out, 0, kIPv6Header);
	out[0] = 0x60;
	store16(out + 4, (uint16)payloadLen);
	out[6] = proto;
	out[7] = 64;						// hop limit
	memcpy(out + 8, orig + 24, 16);		// source = original destination
	memcpy(out + 24, orig + 8, 16);		// destination = original source
}


size_t
BuildIPv6Reject(const uint8* pkt, size_t len, uint8* out, size_t outCapacity)
{
	if (pkt == NULL || out == NULL || len < kIPv6Header || (pkt[0] >> 4) != 6)
		return 0;
	size_t payloadLen = load16(pkt + 4);
	if (kIPv6Header + payloadLen > len)
		return 0;	// truncated
	// Never answer a multicast destination (ff00::/8).
	if (pkt[24] == 0xff)
		return 0;

	const uint8* payload = pkt + kIPv6Header;
	uint8 proto = pkt[6];

	if (proto == kProtoTCP) {
		if (payloadLen < 20)
			return 0;
		uint8 flags = payload[13];
		if ((flags & kTcpRST) != 0)
			return 0;	// never answer a RST
		size_t tcpHeader = (size_t)(payload[12] >> 4) * 4;
		if (tcpHeader < 20 || tcpHeader > payloadLen)
			return 0;
		if (outCapacity < kIPv6Header + 20)
			return 0;

		uint8* tcp = out + kIPv6Header;
		memset(tcp, 0, 20);
		store16(tcp, load16(payload + 2));		// ports swapped
		store16(tcp + 2, load16(payload));
		tcp[12] = 5 << 4;						// data offset: 20 bytes
		// RFC 9293 3.10.7.1: a segment with ACK gets a RST whose sequence
		// number is that ACK; otherwise RST+ACK acknowledging the segment.
		if ((flags & kTcpACK) != 0) {
			store32(tcp + 4, load32(payload + 8));
			tcp[13] = kTcpRST;
		} else {
			uint32 segLen = (uint32)(payloadLen - tcpHeader);
			if ((flags & kTcpSYN) != 0)
				segLen++;
			if ((flags & kTcpFIN) != 0)
				segLen++;
			store32(tcp + 8, load32(payload + 4) + segLen);
			tcp[13] = kTcpRST | kTcpACK;
		}
		reply_header(pkt, out, 20, kProtoTCP);
		store16(tcp + 16, upper_checksum(out, tcp, 20, kProtoTCP));
		return kIPv6Header + 20;
	}

	if (proto == kProtoUDP) {
		if (payloadLen < 8)
			return 0;
		// Type 1 code 4 (port unreachable), 4 unused bytes, then as much of
		// the offending packet as fits in the minimum MTU.
		size_t quoted = kIPv6Header + payloadLen;
		if (quoted > kMinMTU - kIPv6Header - 8)
			quoted = kMinMTU - kIPv6Header - 8;
		size_t icmpLen = 8 + quoted;
		if (outCapacity < kIPv6Header + icmpLen)
			return 0;

		uint8* icmp = out + kIPv6Header;
		memset(icmp, 0, 8);
		icmp[0] = 1;
		icmp[1] = 4;
		memcpy(icmp + 8, pkt, quoted);
		reply_header(pkt, out, icmpLen, kProtoICMPv6);
		store16(icmp + 2, upper_checksum(out, icmp, icmpLen, kProtoICMPv6));
		return kIPv6Header + icmpLen;
	}

	return 0;
}

}	// namespace ts
