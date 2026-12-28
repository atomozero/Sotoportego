/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "OpenVPNDns.h"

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
parse_option(const std::string& option)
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


OpenVPNDns::OpenVPNDns()
	:
	fProfile(),
	fPushed(),
	fContinued(false)
{
}


void
OpenVPNDns::Clear()
{
	fProfile.clear();
	fPushed.clear();
	fContinued = false;
}


void
OpenVPNDns::ScanProfile(const std::string& text)
{
	size_t start = 0;
	while (start < text.length()) {
		size_t end = text.find('\n', start);
		if (end == std::string::npos)
			end = text.length();
		StringList found = parse_option(text.substr(start, end - start));
		for (size_t i = 0; i < found.size(); i++)
			add_once(fProfile, found[i]);
		start = end + 1;
	}
}


void
OpenVPNDns::ScanLogLine(const std::string& line)
{
	// The profile told openvpn to ignore an option that was sent.
	static const char* const kFiltered = "Pushed option removed by filter: '";
	size_t pos = line.find(kFiltered);
	if (pos != std::string::npos) {
		pos += std::string(kFiltered).length();
		StringList removed = parse_option(
			line.substr(pos, line.rfind('\'') - pos));
		for (size_t i = 0; i < removed.size(); i++) {
			fPushed.erase(std::remove(fPushed.begin(), fPushed.end(),
				removed[i]), fPushed.end());
		}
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
		std::string option = line.substr(pos, end - pos);
		StringList found = parse_option(option);
		for (size_t i = 0; i < found.size(); i++)
			add_once(fPushed, found[i]);
		// "2" announces another message, "1" is the last one.
		StringList words = split_words(option);
		if (words.size() == 2 && words[0] == "push-continuation")
			fContinued = words[1] == "2";
		pos = end + 1;
	}
}


std::vector<std::string>
OpenVPNDns::Servers() const
{
	StringList servers = fPushed;
	for (size_t i = 0; i < fProfile.size(); i++)
		add_once(servers, fProfile[i]);
	return servers;
}
