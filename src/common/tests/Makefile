# Tests of the portable helpers. The WireGuard one needs BString: run them on
# Haiku.
#   make -C src/common/tests
CXX ?= g++
CXXFLAGS ?= -std=c++11 -Wall -Wextra -O1
TESTS = wireguard_routes_test openvpn_dns_test

check: $(TESTS)
	./wireguard_routes_test
	./openvpn_dns_test

wireguard_routes_test: wireguard_routes_test.cpp ../WireGuardRoutes.cpp ../WireGuardRoutes.h
	$(CXX) $(CXXFLAGS) -I.. -o $@ wireguard_routes_test.cpp ../WireGuardRoutes.cpp -lbe

openvpn_dns_test: openvpn_dns_test.cpp ../OpenVPNDns.cpp ../OpenVPNDns.h
	$(CXX) $(CXXFLAGS) -I.. -o $@ openvpn_dns_test.cpp ../OpenVPNDns.cpp

clean:
	rm -f $(TESTS)

.PHONY: check clean
