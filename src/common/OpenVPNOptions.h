/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef OPENVPN_OPTIONS_H
#define OPENVPN_OPTIONS_H


#include <string>
#include <vector>


// Finds what an OpenVPN session asks for: its DNS servers, and which traffic has
// to go through the tunnel. We don't let openvpn set these itself on Haiku; it
// reports what the server sent in its log:
//
//   PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1,...'
//
// The profile can hold the same options, in the same words.
class OpenVPNOptions {
public:
								OpenVPNOptions();

	// Forgets everything; for a new session.
			void				Clear();

	// Reads the settings of the profile (the text of the .ovpn file).
			void				ScanProfile(const std::string& text);
	// Reads one line of the log. A new push replaces the options of the one
	// before, unless it is the continuation of it.
			void				ScanLogLine(const std::string& line);

	// The addresses, those of the server first. IPv6 ones are included. Newer
	// versions know another form, "dns server 0 address 10.8.0.1".
			std::vector<std::string> DnsServers() const;

	// Whether all traffic has to go through the tunnel.
			bool				WantsAll() const;
	// Otherwise the IPv4 networks that have to, such as "10.20.0.0/16". Ones
	// that aren't given by address are left out.
			std::vector<std::string> Networks() const;

	// The other end of the tunnel, or nothing when it isn't known yet.
			std::string			Peer() const;

private:
			bool				_IgnoresPush() const;

			std::vector<std::string> fProfile;
			std::vector<std::string> fPushed;
			bool				fContinued;
};


#endif	// OPENVPN_OPTIONS_H
