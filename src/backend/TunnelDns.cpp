/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "TunnelDns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <Entry.h>
#include <File.h>


static const char* const kResolvConf
	= "/boot/system/settings/network/resolv.conf";
static const char* const kResolvBackup
	= "/boot/system/settings/network/resolv.conf.sotoportego";
static const char* const kResolvTemporary
	= "/boot/system/settings/network/resolv.conf.sotoportego-new";

// net_server leaves a file with the first line alone. Without it, a DHCP
// renewal would bring the servers of the network back.
static const char* const kStaticLine = "# Static DNS Only\n";
// How we recognize our own file, also the one of 0.3.1 and earlier.
static const char* const kOurMark = "# Set by Sotoportego";

// More than the resolver uses.
static const size_t kMaxServers = 3;


static bool
read_file(const char* path, BString& content)
{
	content = "";
	BFile file(path, B_READ_ONLY);
	off_t size;
	if (file.InitCheck() != B_OK || file.GetSize(&size) != B_OK
			|| size > 65536) {
		return false;
	}
	char* buffer = content.LockBuffer(size + 1);
	ssize_t got = buffer != NULL ? file.Read(buffer, size) : -1;
	content.UnlockBuffer(got > 0 ? got : 0);
	return got == size;
}


// Replaces the file in one step, so that nobody reads half of it.
static bool
replace_file(const char* path, const BString& content)
{
	BFile file(kResolvTemporary, B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
	bool ok = file.InitCheck() == B_OK
		&& file.Write(content.String(), content.Length()) == content.Length();
	file.Unset();
	if (ok && rename(kResolvTemporary, path) == 0)
		return true;
	unlink(kResolvTemporary);
	return false;
}


static bool
is_ours(const BString& content)
{
	return content.FindFirst(kOurMark) >= 0;
}


void
TunnelDns::ParseServers(const char* list, ServerList& outServers)
{
	BString rest(list);
	rest.ReplaceAll('\t', ' ');
	rest.ReplaceAll(' ', ',');
	int32 start = 0;
	while (start <= rest.Length()) {
		int32 comma = rest.FindFirst(',', start);
		int32 end = comma < 0 ? rest.Length() : comma;
		BString token;
		rest.CopyInto(token, start, end - start);
		start = end + 1;

		in_addr address;
		if (inet_pton(AF_INET, token.String(), &address) != 1)
			continue;
		bool known = false;
		for (size_t i = 0; i < outServers.size(); i++)
			known = known || outServers[i] == token;
		if (!known && outServers.size() < kMaxServers)
			outServers.push_back(token);
	}
}


bool
TunnelDns::Set(const ServerList& servers)
{
	if (servers.empty())
		return true;

	BString content(kStaticLine);
	content << kOurMark << " for the VPN. Your own servers are in\n"
		"# resolv.conf.sotoportego and come back when you disconnect.\n";
	BString list;
	for (size_t i = 0; i < servers.size(); i++) {
		content << "nameserver " << servers[i] << "\n";
		list << (i > 0 ? ", " : "") << servers[i];
	}

	BString current;
	bool exists = read_file(kResolvConf, current);
	if (exists && current == content)
		return true;

	// Whatever somebody else wrote is what has to come back later, also when
	// they did it during the session. Our own file never is.
	if (exists && !is_ours(current)
			&& rename(kResolvConf, kResolvBackup) != 0) {
		fprintf(stderr, "[dns] could not save %s: %s\n", kResolvConf,
			strerror(errno));
		return false;
	}
	if (!replace_file(kResolvConf, content)) {
		fprintf(stderr, "[dns] could not write %s\n", kResolvConf);
		Restore();
		return false;
	}
	printf("[dns] names are looked up at %s, through the tunnel\n",
		list.String());
	return true;
}


void
TunnelDns::Restore()
{
	BString current;
	bool exists = read_file(kResolvConf, current);
	bool saved = BEntry(kResolvBackup).Exists();
	if (exists && !is_ours(current)) {
		// Somebody wrote newer settings over ours.
		if (saved)
			unlink(kResolvBackup);
		return;
	}
	if (saved) {
		if (rename(kResolvBackup, kResolvConf) == 0)
			printf("[dns] the previous servers are back\n");
		else {
			fprintf(stderr, "[dns] could not restore %s: %s\n", kResolvConf,
				strerror(errno));
		}
	} else if (exists) {
		// There was no file before.
		unlink(kResolvConf);
	}
}
