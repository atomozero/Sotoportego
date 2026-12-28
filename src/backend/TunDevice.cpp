/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "TunDevice.h"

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


static bool
looks_like_ipv4(const BString& s)
{
	int dots = 0;
	for (int32 i = 0; i < s.Length(); i++) {
		char c = s.ByteAt(i);
		if (c == '.')
			dots++;
		else if (c < '0' || c > '9')
			return false;
	}
	return dots == 3;
}


// The flags column of `route`'s table: letters and dashes, e.g. "D-----" or
// "--HL--".
static bool
is_flags_token(const BString& s)
{
	if (s.Length() == 0)
		return false;
	bool hasDash = false;
	for (int32 i = 0; i < s.Length(); i++) {
		char c = s.ByteAt(i);
		if (c == '-')
			hasDash = true;
		else if (c < 'A' || c > 'Z')
			return false;
	}
	return hasDash;
}


// One parsed line of `route`'s IPv4 table.
struct RouteLine {
	BString	destination;
	BString	netmask;
	BString	gateway;	// empty when the route has no next-hop
	BString	iface;		// last column
};


// Parse `route`'s table. Haiku prints destination, netmask ("-" for a host
// route), the next-hop ("-" when none), flags, and the interface as the last
// column; the default route is destination 0.0.0.0 / netmask 0.0.0.0. Some
// versions spell the destination "default" with no netmask column. Returns false when `route` couldn't run.
static bool
read_route_table(std::vector<RouteLine>& out)
{
	out.clear();
	FILE* fp = popen("route", "r");
	if (fp == NULL)
		return false;

	char line[512];
	while (fgets(line, sizeof(line), fp) != NULL) {
		BString tokens[16];
		int count = 0;
		char* save = NULL;
		for (char* tok = strtok_r(line, " \t\r\n", &save);
				tok != NULL && count < 16;
				tok = strtok_r(NULL, " \t\r\n", &save)) {
			tokens[count++] = tok;
		}

		RouteLine route;
		int first;
		if (count >= 2 && tokens[0] == "default") {
			route.destination = "0.0.0.0";
			route.netmask = "0.0.0.0";
			first = 1;
		} else if (count >= 3 && looks_like_ipv4(tokens[0])
				&& (looks_like_ipv4(tokens[1]) || tokens[1] == "-")) {
			route.destination = tokens[0];
			route.netmask = tokens[1];
			first = 2;
			// Haiku prints a host route's netmask as "-" and marks it with
			// an H in the flags column:
			//   185.1.2.3               -        10.0.2.2 G-H--- iface
			if (route.netmask == "-") {
				for (int i = 2; i < count - 1; i++) {
					if (is_flags_token(tokens[i])
							&& tokens[i].FindFirst('H') >= 0) {
						route.netmask = "255.255.255.255";
						break;
					}
				}
			}
		} else
			continue;

		route.iface = tokens[count - 1];
		for (int i = first; i < count - 1; i++) {
			if (looks_like_ipv4(tokens[i]) && tokens[i] != "0.0.0.0") {
				route.gateway = tokens[i];
				break;
			}
		}
		out.push_back(route);
	}
	int status = pclose(fp);
	// popen() itself succeeds even when the shell can't find `route`; a 127
	// exit is the "command not found" signal.
	if (WIFEXITED(status) && WEXITSTATUS(status) == 127)
		return false;
	return true;
}


bool
TunDevice::ListDefaultRoutes(std::vector<DefaultRoute>& outRoutes)
{
	outRoutes.clear();
	std::vector<RouteLine> table;
	if (!read_route_table(table))
		return false;
	for (size_t i = 0; i < table.size(); i++) {
		if (table[i].destination != "0.0.0.0" || table[i].netmask != "0.0.0.0")
			continue;
		DefaultRoute route;
		route.gateway = table[i].gateway;
		route.iface = table[i].iface;
		outRoutes.push_back(route);
	}
	return true;
}


bool
TunDevice::ListDefaultRoutes(std::vector<DefaultRoute>& outRoutes, bool ipv4,
	bool ipv6)
{
	outRoutes.clear();
	if (ipv4 && !ListDefaultRoutes(outRoutes))
		return false;
	if (!ipv6)
		return true;

	// The IPv6 table has no netmask column:
	//   ::/0        fe80::2 D----- /dev/net/virtio/0
	FILE* fp = popen("route list inet6 2>/dev/null", "r");
	if (fp == NULL)
		return false;
	char line[512];
	while (fgets(line, sizeof(line), fp) != NULL) {
		char destination[128];
		char gateway[128];
		char flags[32];
		char iface[128];
		if (sscanf(line, "%127s %127s %31s %127s", destination, gateway, flags,
				iface) != 4 || strcmp(destination, "::/0") != 0) {
			continue;
		}
		DefaultRoute route;
		if (strcmp(gateway, "-") != 0)
			route.gateway = gateway;
		route.iface = iface;
		route.ipv6 = true;
		outRoutes.push_back(route);
	}
	int status = pclose(fp);
	return !WIFEXITED(status) || WEXITSTATUS(status) != 127;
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


bool
TunDevice::HasHostRoute(const BString& dest, bool* known)
{
	std::vector<RouteLine> table;
	bool ok = read_route_table(table);
	if (known != NULL)
		*known = ok;
	if (!ok)
		return false;
	for (size_t i = 0; i < table.size(); i++) {
		if (table[i].destination == dest
				&& table[i].netmask == "255.255.255.255") {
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
	if (!ListDefaultRoutes(routes))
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
