# Host-side unit tests for the daemon's portable helpers.
#   make -C src/server/tests            build and run
#   make -C src/server/tests CSV=list.csv   also check a vpngate.net catalogue
CXX ?= g++
CXXFLAGS ?= -std=c++11 -Wall -Wextra -O1

vpngate_config_test: vpngate_config_test.cpp ../VPNGateConfig.cpp ../VPNGateConfig.h
	$(CXX) $(CXXFLAGS) -I.. -o $@ vpngate_config_test.cpp ../VPNGateConfig.cpp

check: vpngate_config_test
	./vpngate_config_test $(CSV)

clean:
	rm -f vpngate_config_test

.DEFAULT_GOAL := check
.PHONY: check clean
