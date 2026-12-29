# Tests of the portable helpers. Most need BString: run them on
# Haiku.
#   make -C src/common/tests
CXX ?= g++
CXXFLAGS ?= -std=c++11 -Wall -Wextra -O1
TESTS = wireguard_routes_test openvpn_options_test protection_test

check: $(TESTS)
	./wireguard_routes_test
	./openvpn_options_test
	./protection_test

wireguard_routes_test: wireguard_routes_test.cpp ../WireGuardRoutes.cpp ../WireGuardRoutes.h
	$(CXX) $(CXXFLAGS) -I.. -o $@ wireguard_routes_test.cpp ../WireGuardRoutes.cpp -lbe

openvpn_options_test: openvpn_options_test.cpp ../OpenVPNOptions.cpp ../OpenVPNOptions.h
	$(CXX) $(CXXFLAGS) -I.. -o $@ openvpn_options_test.cpp ../OpenVPNOptions.cpp

protection_test: protection_test.cpp ../Protection.cpp ../Protection.h ../RouteTable.cpp
	$(CXX) $(CXXFLAGS) -I.. -o $@ protection_test.cpp ../Protection.cpp ../RouteTable.cpp -lbe -lnetwork

clean:
	rm -f $(TESTS)

.PHONY: check clean
