/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "TunDevice.h"

#include "RouteTable.h"

#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>


extern "C" char** environ;


bool
TunDevice::RunIfconfig(const char* const argv[], bool quiet)
{
	pid_t pid = -1;
	posix_spawn_file_actions_t actions;
	posix_spawn_file_actions_t* actionsPtr = NULL;
	bool actionsInited = false;
	if (quiet && posix_spawn_file_actions_init(&actions) == 0) {
		actionsInited = true;
		if (posix_spawn_file_actions_addopen(&actions, STDERR_FILENO,
				"/dev/null", O_WRONLY, 0) == 0) {
			actionsPtr = &actions;
		}
	}

	int rc = posix_spawnp(&pid, "ifconfig", actionsPtr, NULL,
		(char* const*)argv, environ);
	// Destroy whenever init succeeded, not just when we ended up passing the
	// actions to spawn: if addopen failed, actionsPtr stayed NULL but the
	// initialised object still had to be freed.
	if (actionsInited)
		posix_spawn_file_actions_destroy(&actions);

	if (rc != 0) {
		fprintf(stderr, "[tun] spawn(ifconfig) failed: %s\n", strerror(rc));
		return false;
	}
	int status = 0;
	if (waitpid(pid, &status, 0) != pid)
		return false;
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}


bool
TunDevice::ProbeFreeSlot(BString& outInterface, BString& outNode)
{
	outInterface = "";
	outNode = "";

	for (int slot = 0; slot < 8; slot++) {
		BString interfaceName;
		interfaceName << "tun/" << slot;

		// Quiet mode for the probe: an "Invalid Argument" on --delete just
		// means the slot wasn't in the interface list, and a "General system
		// error" on up means the kernel left this slot in a stuck state
		// (typically after a kill -9 of the previous session) and only a
		// reboot will free it. Both are expected outcomes of the probe;
		// logging them as ifconfig errors makes a clean startup look broken.
		const char* const ifconfigDelete[] = {
			"ifconfig", "--delete", interfaceName.String(), NULL
		};
		RunIfconfig(ifconfigDelete, /*quiet=*/true);

		const char* const ifconfigUp[] = {
			"ifconfig", interfaceName.String(), "up", NULL
		};
		if (RunIfconfig(ifconfigUp, /*quiet=*/true)) {
			outInterface = interfaceName;
			outNode << "/dev/tun/" << slot;
			printf("[tun] using %s (%s)\n",
				outInterface.String(), outNode.String());
			return true;
		}
		printf("[tun] %s is stuck (kernel-side); trying next slot\n",
			interfaceName.String());
	}

	return false;
}


bool
TunDevice::RunRoute(const char* const argv[])
{
	// Printable form for the log so the user can correlate with a hand-run
	// command.
	BString line("[route]");
	for (int i = 1; argv[i] != NULL; i++) {
		line << " ";
		line << argv[i];
	}

	pid_t pid = -1;
	int rc = posix_spawnp(&pid, "route", NULL, NULL,
		(char* const*)argv, environ);
	if (rc != 0) {
		fprintf(stderr, "%s [spawn failed: %s]\n", line.String(), strerror(rc));
		return false;
	}
	int status = 0;
	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "%s [waitpid failed]\n", line.String());
		return false;
	}
	bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
	if (ok)
		printf("%s\n", line.String());
	else {
		fprintf(stderr, "%s [exit %d]\n", line.String(),
			WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	}
	return ok;
}


bool
TunDevice::ListDefaultRoutes(std::vector<DefaultRoute>& outRoutes, bool ipv4,
	bool ipv6)
{
	outRoutes.clear();
	for (int family = 0; family < 2; family++) {
		if (family == 0 ? !ipv4 : !ipv6)
			continue;
		std::vector<RouteTable::Route> table;
		if (!RouteTable::Read(family == 1, table))
			return false;
		for (size_t i = 0; i < table.size(); i++) {
			if (!table[i].isDefault)
				continue;
			DefaultRoute route;
			route.gateway = table[i].gateway;
			route.iface = table[i].iface;
			route.ipv6 = table[i].ipv6;
			outRoutes.push_back(route);
		}
	}
	return true;
}


bool
TunDevice::IsTunInterface(const BString& iface)
{
	return iface.StartsWith("tun/") || iface.StartsWith("/dev/tun/");
}


static void
change_default_route(const char* command, const TunDevice::DefaultRoute& route)
{
	const char* argv[8];
	int count = 0;
	argv[count++] = "route";
	argv[count++] = command;
	argv[count++] = route.iface.String();
	argv[count++] = route.ipv6 ? "inet6" : "inet";
	argv[count++] = "default";
	if (route.gateway.Length() > 0) {
		argv[count++] = "gw";
		argv[count++] = route.gateway.String();
	}
	argv[count] = NULL;
	TunDevice::RunRoute(argv);
}


void
TunDevice::AddDefaultRoute(const DefaultRoute& route)
{
	change_default_route("add", route);
}


void
TunDevice::DeleteDefaultRoute(const DefaultRoute& route)
{
	change_default_route("delete", route);
}


void
TunDevice::AddHostRoute(const BString& address, const BString& gateway,
	const BString& iface)
{
	const char* const argv[] = {
		"route", "add", iface.String(), "inet", address.String(), "gw",
		gateway.String(), "netmask", "255.255.255.255", NULL
	};
	RunRoute(argv);
}


void
TunDevice::DeleteHostRoute(const BString& address, const BString& gateway,
	const BString& iface)
{
	const char* const argv[] = {
		"route", "delete", iface.String(), "inet", address.String(), "gw",
		gateway.String(), "netmask", "255.255.255.255", NULL
	};
	RunRoute(argv);
}


bool
TunDevice::HasHostRoute(const BString& address, const BString& gateway,
	const BString& iface)
{
	std::vector<RouteTable::Route> table;
	if (!RouteTable::Read(false, table))
		return false;
	for (size_t i = 0; i < table.size(); i++) {
		if (table[i].isHost && table[i].destination == address
				&& table[i].gateway == gateway && table[i].iface == iface) {
			return true;
		}
	}
	return false;
}


bool
TunDevice::DefaultGateway(BString& gateway, BString& iface)
{
	// The first default route that has a next-hop and isn't a tunnel's.
	std::vector<DefaultRoute> routes;
	if (!ListDefaultRoutes(routes, true, false))
		return false;
	for (size_t i = 0; i < routes.size(); i++) {
		if (routes[i].gateway.Length() > 0
				&& !IsTunInterface(routes[i].iface)) {
			gateway = routes[i].gateway;
			iface = routes[i].iface;
			return true;
		}
	}
	return false;
}
