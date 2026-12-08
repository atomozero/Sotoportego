/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 *
 * Unit test for VPNGateConfig. Plain C++, builds and runs on any host:
 *   make -C src/server/tests
 * Optionally pass a vpngate.net CSV (from
 * https://www.vpngate.net/api/iphone/) to also check every real config:
 *   ./vpngate_config_test list.csv
 */


#include "VPNGateConfig.h"

#include <stdio.h>

#include <fstream>
#include <string>
#include <vector>


static int sPass = 0;
static int sFail = 0;

#define CHECK(cond, msg) do { \
	if (cond) sPass++; \
	else { sFail++; printf("  FAIL: %s\n", msg); } \
} while (0)


static size_t
count(const std::string& text, const std::string& needle)
{
	size_t n = 0;
	for (size_t pos = text.find(needle); pos != std::string::npos;
			pos = text.find(needle, pos + 1))
		n++;
	return n;
}


static void
test_base64()
{
	std::string out;
	CHECK(VPNGateConfig::DecodeBase64("aGVsbG8=", out) && out == "hello",
		"base64 with padding");
	CHECK(VPNGateConfig::DecodeBase64("aGVs\r\nbG8", out) && out == "hello",
		"base64 skips line breaks");
	CHECK(!VPNGateConfig::DecodeBase64("aGV*", out), "base64 rejects junk");
	CHECK(!VPNGateConfig::DecodeBase64("aGVsb", out), "base64 rejects truncation");
	CHECK(VPNGateConfig::DecodeBase64("", out) && out.empty(), "empty input");
}


static void
test_protocol()
{
	CHECK(VPNGateConfig::Protocol("client\nproto tcp\nremote a 1\n") == "tcp",
		"proto tcp");
	CHECK(VPNGateConfig::Protocol("proto udp\r\n") == "udp", "proto udp CRLF");
	CHECK(VPNGateConfig::Protocol("  proto\ttcp-client\n") == "tcp",
		"proto tcp-client");
	CHECK(VPNGateConfig::Protocol("#proto udp\nproto tcp\n") == "tcp",
		"commented proto ignored");
	CHECK(VPNGateConfig::Protocol("protocol x\nremote a\n").empty(),
		"no proto line");
}


static void
test_auth_user_pass()
{
	std::string c = "client\n#auth-user-pass\nremote a 1\n";
	std::string r = VPNGateConfig::WithAuthUserPass(c);
	CHECK(r == "client\nauth-user-pass\nremote a 1\n", "uncomment #");

	r = VPNGateConfig::WithAuthUserPass("client\n; auth-user-pass\n");
	CHECK(r == "client\n auth-user-pass\n", "uncomment ;");

	c = "client\nauth-user-pass\n";
	CHECK(VPNGateConfig::WithAuthUserPass(c) == c, "already active: unchanged");

	r = VPNGateConfig::WithAuthUserPass("client\nremote a 1");
	CHECK(r == "client\nremote a 1\nauth-user-pass\n", "appended when missing");

	// Not fooled by similar options.
	r = VPNGateConfig::WithAuthUserPass("auth-user-pass-verify x\n");
	CHECK(count(r, "\nauth-user-pass\n") == 1, "auth-user-pass-verify isn't it");

	// Only the first commented line is enabled.
	r = VPNGateConfig::WithAuthUserPass("#auth-user-pass\n#auth-user-pass\n");
	CHECK(r == "auth-user-pass\n#auth-user-pass\n", "first commented only");
}


// Split one CSV line (vpngate's has no quoted fields).
static std::vector<std::string>
split(const std::string& line)
{
	std::vector<std::string> fields;
	size_t start = 0;
	for (;;) {
		size_t comma = line.find(',', start);
		fields.push_back(line.substr(start, comma - start));
		if (comma == std::string::npos)
			break;
		start = comma + 1;
	}
	return fields;
}


static void
test_real_catalogue(const char* path)
{
	std::ifstream in(path);
	std::string line;
	int servers = 0;
	int decoded = 0;
	int withProto = 0;
	int activeAuth = 0;
	while (std::getline(in, line)) {
		std::vector<std::string> f = split(line);
		if (f.size() < 15 || f[0] == "*vpn_servers" || f[0] == "#HostName")
			continue;
		servers++;
		std::string config;
		if (!VPNGateConfig::DecodeBase64(f[14].c_str(), config))
			continue;
		decoded++;
		if (!VPNGateConfig::Protocol(config).empty())
			withProto++;
		std::string fixed = VPNGateConfig::WithAuthUserPass(config);
		if (count("\n" + fixed, "\nauth-user-pass") == 1)
			activeAuth++;
	}
	printf("  catalogue: %d servers, %d decoded, %d with proto, "
		"%d with exactly one active auth-user-pass\n",
		servers, decoded, withProto, activeAuth);
	CHECK(servers > 0, "catalogue has servers");
	CHECK(decoded == servers, "every config decodes");
	CHECK(withProto == servers, "every config has a protocol");
	CHECK(activeAuth == servers, "every config gets one active auth-user-pass");
}


int
main(int argc, char** argv)
{
	printf("VPNGateConfig test\n");
	test_base64();
	test_protocol();
	test_auth_user_pass();
	if (argc > 1)
		test_real_catalogue(argv[1]);
	printf("---\n%d passed, %d failed\n", sPass, sFail);
	return sFail == 0 ? 0 : 1;
}
