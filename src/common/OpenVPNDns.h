/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef OPENVPN_DNS_H
#define OPENVPN_DNS_H


#include <string>
#include <vector>


// Finds the DNS servers of an OpenVPN session. openvpn itself doesn't set them
// on Haiku; it only reports what the server sent in its log:
//
//   PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1,...'
//
// A profile can also name them, in the same words. Newer versions know another
// form, "dns server 0 address 10.8.0.1".
class OpenVPNDns {
public:
								OpenVPNDns();

	// Forgets everything; for a new session.
			void				Clear();

	// Reads the settings of the profile (the text of the .ovpn file).
			void				ScanProfile(const std::string& text);
	// Reads one line of the log. A new push replaces the servers of the one
	// before, unless it is the continuation of it.
			void				ScanLogLine(const std::string& line);

	// The addresses, those of the server first. IPv6 ones are included.
			std::vector<std::string> Servers() const;

private:
			std::vector<std::string> fProfile;
			std::vector<std::string> fPushed;
			bool				fContinued;
};


#endif	// OPENVPN_DNS_H
