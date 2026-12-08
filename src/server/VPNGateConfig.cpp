/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */


#include "VPNGateConfig.h"

#include <string.h>


namespace VPNGateConfig {


bool
DecodeBase64(const char* in, std::string& out)
{
	static const char* const kAlphabet
		= "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

	out.clear();
	if (in == NULL)
		return false;

	unsigned int buffer = 0;
	int bits = 0;
	for (const char* p = in; *p != '\0'; p++) {
		char c = *p;
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
			continue;
		if (c == '=')
			break;
		const char* hit = strchr(kAlphabet, c);
		if (hit == NULL)
			return false;
		buffer = (buffer << 6) | (unsigned int)(hit - kAlphabet);
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out.push_back((char)((buffer >> bits) & 0xff));
		}
	}
	// A lone 6-bit group left over means the input was truncated mid-quantum.
	return bits < 6;
}


// Calls `visit(start, end)` for each line, without its line ending.
template<typename Visitor>
static void
for_each_line(const std::string& text, Visitor visit)
{
	size_t start = 0;
	while (start <= text.size()) {
		size_t end = text.find('\n', start);
		if (end == std::string::npos)
			end = text.size();
		size_t stop = end;
		if (stop > start && text[stop - 1] == '\r')
			stop--;
		visit(start, stop);
		if (end == text.size())
			break;
		start = end + 1;
	}
}


static size_t
skip_blanks(const std::string& text, size_t pos, size_t end)
{
	while (pos < end && (text[pos] == ' ' || text[pos] == '\t'))
		pos++;
	return pos;
}


// True if text[pos, end) starts with `word` followed by a blank or the end.
static bool
starts_with_word(const std::string& text, size_t pos, size_t end,
	const char* word)
{
	size_t len = strlen(word);
	if (end - pos < len || text.compare(pos, len, word) != 0)
		return false;
	return pos + len == end || text[pos + len] == ' '
		|| text[pos + len] == '\t';
}


std::string
Protocol(const std::string& config)
{
	std::string result;
	for_each_line(config, [&](size_t start, size_t end) {
		if (!result.empty())
			return;
		size_t pos = skip_blanks(config, start, end);
		if (!starts_with_word(config, pos, end, "proto"))
			return;
		pos = skip_blanks(config, pos + 5, end);
		if (config.compare(pos, 3, "tcp") == 0)
			result = "tcp";
		else if (config.compare(pos, 3, "udp") == 0)
			result = "udp";
	});
	return result;
}


std::string
WithAuthUserPass(const std::string& config)
{
	// Already active? Leave the config alone.
	bool active = false;
	size_t commented = std::string::npos;	// offset of the comment mark
	for_each_line(config, [&](size_t start, size_t end) {
		size_t pos = skip_blanks(config, start, end);
		if (starts_with_word(config, pos, end, "auth-user-pass")) {
			active = true;
		} else if (pos < end && (config[pos] == '#' || config[pos] == ';')
			&& commented == std::string::npos) {
			size_t word = skip_blanks(config, pos + 1, end);
			if (starts_with_word(config, word, end, "auth-user-pass"))
				commented = pos;
		}
	});
	if (active)
		return config;

	std::string result(config);
	if (commented != std::string::npos) {
		result.erase(commented, 1);
		return result;
	}
	if (!result.empty() && result[result.size() - 1] != '\n')
		result += "\n";
	result += "auth-user-pass\n";
	return result;
}

}	// namespace VPNGateConfig
