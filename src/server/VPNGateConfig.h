/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef VPNGATE_CONFIG_H
#define VPNGATE_CONFIG_H


#include <string>


// Helpers for the OpenVPN configs vpngate.net ships (base64 in its catalogue).
// Plain C++ on purpose: no Haiku types, so they can be unit-tested anywhere.
namespace VPNGateConfig {

// RFC 4648 base64. Whitespace is skipped; returns false on any other
// character outside the alphabet, or on input truncated mid-quantum.
bool			DecodeBase64(const char* in, std::string& out);

// "tcp" or "udp" from the config's first active `proto` line ("tcp-client"
// counts as tcp), or "" if it has none.
std::string		Protocol(const std::string& config);

// vpngate's configs carry `auth-user-pass` commented out, so openvpn never
// asks for credentials and the servers answer AUTH_FAILED. Returns the
// config with that line active: a commented one ("#" or ";") is
// uncommented, and if there is none at all it is appended.
std::string		WithAuthUserPass(const std::string& config);

}	// namespace VPNGateConfig


#endif	// VPNGATE_CONFIG_H
