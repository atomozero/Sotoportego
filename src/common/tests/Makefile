# Tests of the portable helpers that need BString: run them on Haiku.
#   make -C src/common/tests
CXX ?= g++
CXXFLAGS ?= -std=c++11 -Wall -Wextra -O1

wireguard_routes_test: wireguard_routes_test.cpp ../WireGuardRoutes.cpp ../WireGuardRoutes.h
	$(CXX) $(CXXFLAGS) -I.. -o $@ wireguard_routes_test.cpp ../WireGuardRoutes.cpp -lbe

check: wireguard_routes_test
	./wireguard_routes_test

clean:
	rm -f wireguard_routes_test

.DEFAULT_GOAL := check
.PHONY: check clean
