/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "OpenVPNOptions.h"

#include <stdio.h>
#include <stdlib.h>

#include <algorithm>


typedef std::vector<std::string> StringList;


static StringList
split_words(const std::string& text)
{
	StringList words;
	std::string word;
	for (size_t i = 0; i <= text.length(); i++) {
		char c = i < text.length() ? text[i] : ' ';
		if (c == ' ' || c == '\t' || c == '\r' || c == '"' || c == '\'') {
			if (!word.empty())
				words.push_back(word);
			word.clear();
		} else
			word += c;
	}
	return words;
}


static void
add_once(StringList& list, const std::string& item)
{
	if (std::find(list.begin(), list.end(), item) == list.end())
		list.push_back(item);
}


// "[2001:db8::1]:53" and "10.8.0.1:53" also carry a port.
static std::string
strip_port(const std::string& address)
{
	if (!address.empty() && address[0] == '[')
		return address.substr(1, address.find(']') - 1);
	size_t colon = address.find(':');
	if (colon != std::string::npos && colon == address.rfind(':'))
		return address.substr(0, colon);
	return address;
}


// The addresses that one option names, if it is about DNS servers.
static StringList
dns_servers(const std::string& option)
{
	StringList words = split_words(option);
	StringList found;
	if (words.size() >= 3 && words[0] == "dhcp-option"
			&& (words[1] == "DNS" || words[1] == "DNS6")) {
		found.push_back(words[2]);
	} else if (words.size() >= 5 && words[0] == "dns" && words[1] == "server"
			&& words[3] == "address") {
		for (size_t i = 4; i < words.size(); i++)
			found.push_back(strip_port(words[i]));
	}
	return found;
}


// The option with single blanks, for comparing.
static std::string
normalize(const std::string& option)
{
	StringList words = split_words(option);
	std::string text;
	for (size_t i = 0; i < words.size(); i++)
		text += (i > 0 ? " " : "") + words[i];
	return text;
}


static bool
parse_address(const std::string& text, unsigned& address)
{
	unsigned a, b, c, d;
	char end;
	if (sscanf(text.c_str(), "%3u.%3u.%3u.%3u%c", &a, &b, &c, &d, &end) != 4
			|| a > 255 || b > 255 || c > 255 || d > 255) {
		return false;
	}
	address = a << 24 | b << 16 | c << 8 | d;
	return true;
}


// "10.20.0.0" and "255.255.0.0" give "10.20.0.0/16".
static std::string
network(const std::string& address, const std::string& netmask)
{
	unsigned net, mask;
	if (!parse_address(address, net) || !parse_address(netmask, mask))
		return "";
	int prefix = 0;
	while (prefix < 32 && (mask & (1u << (31 - prefix))) != 0)
		prefix++;
	if (prefix < 32 && (mask << prefix) != 0)
		return "";
	net &= mask;
	char text[32];
	snprintf(text, sizeof(text), "%u.%u.%u.%u/%d", net >> 24, net >> 16 & 255,
		net >> 8 & 255, net & 255, prefix);
	return text;
}


OpenVPNOptions::OpenVPNOptions()
	:
	fProfile(),
	fPushed(),
	fContinued(false)
{
}


void
OpenVPNOptions::Clear()
{
	fProfile.clear();
	fPushed.clear();
	fContinued = false;
}


void
OpenVPNOptions::ScanProfile(const std::string& text)
{
	// Keys and certificates are inline, between "<ca>" and "</ca>".
	bool inside = false;
	size_t start = 0;
	while (start < text.length()) {
		size_t end = text.find('\n', start);
		if (end == std::string::npos)
			end = text.length();
		std::string option = normalize(text.substr(start, end - start));
		start = end + 1;
		if (option.empty() || option[0] == '#' || option[0] == ';')
			continue;
		if (option[0] == '<') {
			inside = option.compare(0, 2, "</") != 0
				&& option.compare(0, 11, "<connection") != 0;
			continue;
		}
		if (!inside)
			add_once(fProfile, option);
	}
}


void
OpenVPNOptions::ScanLogLine(const std::string& line)
{
	// The profile told openvpn to ignore an option that was sent.
	static const char* const kFiltered = "Pushed option removed by filter: '";
	size_t pos = line.find(kFiltered);
	if (pos != std::string::npos) {
		pos += std::string(kFiltered).length();
		std::string removed = normalize(
			line.substr(pos, line.rfind('\'') - pos));
		fPushed.erase(std::remove(fPushed.begin(), fPushed.end(), removed),
			fPushed.end());
		return;
	}

	static const char* const kPush = "'PUSH_REPLY,";
	pos = line.find(kPush);
	if (pos == std::string::npos)
		return;
	pos += std::string(kPush).length();
	if (!fContinued)
		fPushed.clear();
	fContinued = false;

	size_t last = line.rfind('\'');
	if (last == std::string::npos || last < pos)
		last = line.length();
	while (pos < last) {
		size_t end = std::min(line.find(',', pos), last);
		std::string option = normalize(line.substr(pos, end - pos));
		pos = end + 1;
		// "2" announces another message, "1" is the last one.
		if (option.compare(0, 18, "push-continuation ") == 0)
			fContinued = option[18] == '2';
		else if (!option.empty())
			add_once(fPushed, option);
	}
}


std::vector<std::string>
OpenVPNOptions::DnsServers() const
{
	StringList servers;
	for (int source = _IgnoresPush() ? 1 : 0; source < 2; source++) {
		const StringList& options = source == 0 ? fPushed : fProfile;
		for (size_t i = 0; i < options.size(); i++) {
			StringList found = dns_servers(options[i]);
			for (size_t j = 0; j < found.size(); j++)
				add_once(servers, found[j]);
		}
	}
	return servers;
}


bool
OpenVPNOptions::WantsAll() const
{
	for (int source = _IgnoresPush() ? 1 : 0; source < 2; source++) {
		const StringList& options = source == 0 ? fPushed : fProfile;
		for (size_t i = 0; i < options.size(); i++) {
			StringList words = split_words(options[i]);
			if (words[0] == "redirect-gateway"
					&& std::find(words.begin(), words.end(), "!ipv4")
						== words.end()) {
				return true;
			}
		}
	}
	return false;
}


std::vector<std::string>
OpenVPNOptions::Networks() const
{
	StringList networks;
	for (size_t i = 0; i < fPushed.size(); i++) {
		// "ifconfig 10.8.0.2 255.255.255.0" is the network of the tunnel; the
		// older form has the address of the other end instead of a mask.
		StringList words = split_words(fPushed[i]);
		if (words[0] == "ifconfig" && words.size() >= 3) {
			std::string own = network(words[1], words[2]);
			add_once(networks, words[2].compare(0, 4, "255.") == 0
				&& !own.empty() ? own : words[2] + "/32");
		}
	}
	for (int source = _IgnoresPush() ? 1 : 0; source < 2; source++) {
		const StringList& options = source == 0 ? fPushed : fProfile;
		for (size_t i = 0; i < options.size(); i++) {
			StringList words = split_words(options[i]);
			// With "net_gateway" the network has to stay outside.
			if (words[0] != "route" || words.size() < 2
					|| (words.size() > 3 && words[3] == "net_gateway")) {
				continue;
			}
			bool noMask = words.size() < 3 || words[2] == "default";
			std::string found = network(words[1],
				noMask ? "255.255.255.255" : words[2]);
			if (!found.empty())
				add_once(networks, found);
		}
	}
	return networks;
}


std::string
OpenVPNOptions::Peer() const
{
	unsigned address;
	for (int source = 0; source < 2; source++) {
		const StringList& options = source == 0 ? fPushed : fProfile;
		std::string peer;
		for (size_t i = 0; i < options.size(); i++) {
			StringList words = split_words(options[i]);
			if (words[0] == "route-gateway" && words.size() > 1
					&& parse_address(words[1], address)) {
				return words[1];
			}
			// Without "topology subnet" the other end is only named here.
			if (words[0] == "ifconfig" && words.size() > 2
					&& parse_address(words[2], address)
					&& address >> 24 != 255) {
				peer = words[2];
			}
		}
		if (!peer.empty())
			return peer;
	}
	return "";
}


// The profile can refuse what the server sends about routes and DNS servers.
bool
OpenVPNOptions::_IgnoresPush() const
{
	return std::find(fProfile.begin(), fProfile.end(), "route-nopull")
		!= fProfile.end();
}
