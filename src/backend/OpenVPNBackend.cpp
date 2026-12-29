/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "OpenVPNBackend.h"

#include "RouteTable.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#include <Autolock.h>
#include <Directory.h>
#include <File.h>
#include <FindDirectory.h>
#include <Looper.h>
#include <Message.h>
#include <MessageRunner.h>
#include <Messenger.h>
#include <Path.h>

#include "TunDevice.h"
#include "VPNProtocol.h"


// Private 'what' codes posted from worker contexts back to the looper.
static const uint32 kMsgInternalEvent	= 'oEvt';
static const uint32 kMsgReaderExited	= 'oRDr';
// Posted to the looper (by BMessageRunner fMgmtPoll, and once immediately from
// Connect) to drive one management-socket connect attempt.
static const uint32 kMsgTryMgmtConnect	= 'oTMC';
// Route retry while a CONNECTED is held back, and the live route watchdog.
static const uint32 kMsgRouteRetry		= 'oRRt';
static const uint32 kMsgRouteWatch		= 'oRWt';

// CONNECTED is held back until the tunnel owns the default route; retry this
// many times at this interval before giving up with an error.
static const int kRouteRetryAttempts		= 10;	// 5s total
static const bigtime_t kRouteRetryInterval	= 500000;
// How often the watchdog re-reads the routing table during a session.
static const bigtime_t kRouteWatchInterval	= 250000;
// How many failed repairs in a row restart the session.
static const int32 kRouteRepairAttempts		= 8;
// How many looks to leave out when the server has no route (2 seconds): the
// network is probably reconnecting.
static const int32 kRouteWatchPause			= 8;
// How long openvpn may look a server up while it reconnects.
static const bigtime_t kResolveTimeout		= 10000000;
// openvpn told us which server it is trying now.
static const uint32 kMsgServerAddress		= 'oSrv';
// openvpn looks a server up now.
static const uint32 kMsgServerLookup		= 'oLup';

// Reader buffer size; openvpn lines are short.
static const size_t kReaderBufferSize	= 2048;

// Connect attempts to the management socket before giving up. openvpn opens
// the listen socket very early but not before we return from posix_spawnp,
// so a short retry loop is enough.
static const int kMgmtConnectAttempts	= 50;	// 5s total at 100ms each
static const bigtime_t kMgmtConnectInterval	= 100000;

// Range of local TCP ports we'll try for the management interface. Picked at
// random within this range; a collision just means the retry-connect below
// fails and we surface an error.
static const int kMgmtPortBase		= 17500;
static const int kMgmtPortSpread	= 200;


extern "C" char** environ;


// --- helpers ---------------------------------------------------------------

static std::string
escape_arg(const BString& value)
{
	// The management protocol is line-oriented: '\n' (and the rare '\r')
	// embedded in an argument would terminate the command early and turn
	// the tail into a second, injected command. We have to escape those in
	// addition to '\' and '"'.
	std::string out;
	const char* s = value.String();
	for (size_t i = 0; s[i] != '\0'; i++) {
		char c = s[i];
		switch (c) {
			case '\\':
			case '"':
				out += '\\';
				out += c;
				break;
			case '\n':
				out += '\\';
				out += 'n';
				break;
			case '\r':
				out += '\\';
				out += 'r';
				break;
			default:
				out += c;
				break;
		}
	}
	return out;
}


static std::string
read_text_file(const char* path)
{
	std::string text;
	BFile file(path, B_READ_ONLY);
	char buffer[4096];
	ssize_t got;
	while (file.InitCheck() == B_OK && text.length() < 1024 * 1024
			&& (got = file.Read(buffer, sizeof(buffer))) > 0) {
		text.append(buffer, (size_t)got);
	}
	return text;
}


static int32
count_servers(const std::string& profile)
{
	int32 count = 0;
	size_t start = 0;
	while (start < profile.length()) {
		size_t end = profile.find('\n', start);
		if (end == std::string::npos)
			end = profile.length();
		size_t word = profile.find_first_not_of(" \t", start);
		if (word < end && profile.compare(word, 6, "remote") == 0
				&& word + 6 < end
				&& (profile[word + 6] == ' ' || profile[word + 6] == '\t')) {
			count++;
		}
		start = end + 1;
	}
	return count;
}


// The address in a line like "UDPv4 link remote: [AF_INET]185.1.2.3:1194", or
// nothing.
static std::string
server_address(const std::string& line)
{
	if (line.find(" link remote: [AF_INET]") == std::string::npos
			&& line.find("establish TCP connection with [AF_INET]")
				== std::string::npos) {
		return "";
	}
	size_t start = line.find("[AF_INET]") + 9;
	size_t end = line.find(':', start);
	return end != std::string::npos ? line.substr(start, end - start) : "";
}


// --- OpenVPNBackend --------------------------------------------------------

OpenVPNBackend::OpenVPNBackend()
	:
	VPNBackend("OpenVPNBackend"),
	fState(VPN_STATE_DISCONNECTED),
	fStats(),
	fProfile(),
	fLocalIP(),
	fRemoteIP(),
	fAuthUsername(),
	fAuthPassword(),
	fOrigGateway(),
	fOrigGatewayIface(),
	fTunPeer(),
	fInstalledServerIP(),
	fInstalledTunPeer(),
	fRoutesInstalled(false),
	fTunInterface(),
	fTunNode(),
	fManagement(),
	fPid(-1),
	fSocket(-1),
	fStderrFd(-1),
	fMgmtPort(0),
	fReader(-1),
	fStderrReader(-1),
	fStopRequested(false),
	fMgmtPoll(NULL),
	fMgmtAttempt(0),
	fRouteRetry(NULL),
	fRouteRetryAttempt(0),
	fRouteWatch(NULL),
	fTunAddressPending(false),
	fRouteWatchPause(0),
	fRouteRepairFailures(0),
	fServerCount(0),
	fResolvingSince(0),
	fOptions(),
	fCarriesAll(true),
	fNetworks(),
	fDnsServers()
{
	srand((unsigned)time(NULL) ^ (unsigned)find_thread(NULL));
}


OpenVPNBackend::~OpenVPNBackend()
{
	_Cleanup(true);
}


status_t
OpenVPNBackend::Connect(const VPNProfile& profile)
{
	if (fState != VPN_STATE_DISCONNECTED && fState != VPN_STATE_ERROR)
		return B_NOT_ALLOWED;

	if (Looper() == NULL) {
		// The backend must be attached to the daemon's looper before use, so
		// that BMessenger(this) is addressable from the reader thread.
		return B_NO_INIT;
	}

	if (profile.fConfigPath.Length() == 0) {
		_SetState(VPN_STATE_ERROR, "profile has no .ovpn config path");
		return B_BAD_VALUE;
	}

	fProfile = profile;
	fStats.Reset();
	fLocalIP = "";
	fRemoteIP = profile.fServer;
	fStopRequested = false;
	{
		BAutolock guard(fScanLock);
		std::string text = read_text_file(profile.fConfigPath.String());
		fOptions.Clear();
		fOptions.ScanProfile(text);
		fServerCount = count_servers(text);
		fResolvingSince = 0;
	}

	// Take ownership of the "we're connecting" status BEFORE we do any
	// blocking work below. The check above is not an atomic test-and-set,
	// so a second Connect() arriving while we're still spawning would
	// otherwise sail past it and start a second openvpn process whose
	// pid would overwrite ours -- leaving the first openvpn unreapable.
	// _SetState here also pushes "Connecting" to subscribers immediately
	// instead of after the spawn finishes.
	_SetState(VPN_STATE_CONNECTING);

	printf("[OpenVPN] connect requested: profile='%s' config='%s'\n",
		fProfile.fName.String(), fProfile.fConfigPath.String());

	// Pick a free Haiku tun/N slot and bring it up (see TunDevice::ProbeFreeSlot
	// for the delete-then-up rationale).
	//
	// Note: we deliberately do NOT pre-assign an address (e.g. 0.0.0.0)
	// before openvpn starts. With --dev-node /dev/tun/N openvpn opens the
	// device very early; if the interface already has an address bound to
	// it, that open blocks on Haiku and openvpn goes silent forever after
	// `hold release`. The plain `up` that ProbeFreeSlot does works.
	if (!TunDevice::ProbeFreeSlot(fTunInterface, fTunNode)) {
		_SetState(VPN_STATE_ERROR,
			"no usable tun slot (every /dev/tun/N is stuck; reboot needed?)");
		return B_ERROR;
	}

	if (!_SpawnOpenVPN(fProfile)) {
		_SetState(VPN_STATE_ERROR,
			"could not start openvpn (is it installed?)");
		return B_ERROR;
	}

	// Start the stderr-reader BEFORE the management connect. If openvpn
	// refuses to start (bad --dev-node, bad .ovpn, missing cert, anything
	// printed to stderr before it opens the management socket), we'd
	// otherwise close the pipe in _Cleanup() and lose the actual reason --
	// the user would only see "could not reach openvpn management port".
	_StartStderrReader();

	// Connect to openvpn's management socket asynchronously. openvpn opens
	// the listen socket shortly after we return from posix_spawnp, so we
	// poll for it. Running this as a looper-driven poll (rather than a
	// blocking retry loop that pins the looper for up to 5s) keeps the
	// daemon answering GetStatus/Disconnect/other clients during the connect,
	// and -- crucially -- lets a Disconnect() arriving mid-connect actually
	// cancel it. The rest of the handshake happens in _OnMgmtConnected once
	// the socket is up.
	_BeginMgmtConnect();
	return B_OK;
}


status_t
OpenVPNBackend::Disconnect()
{
	if (fState == VPN_STATE_DISCONNECTED)
		return B_OK;

	printf("[OpenVPN] disconnect requested\n");
	fStopRequested = true;

	if (fSocket >= 0)
		_SendCommand("signal SIGTERM");
	else if (fPid > 0)
		kill(fPid, SIGTERM);

	return B_OK;
}


VPNState
OpenVPNBackend::State() const
{
	return fState;
}


VPNStats
OpenVPNBackend::Stats() const
{
	return fStats;
}


const char*
OpenVPNBackend::BackendName() const
{
	return "OpenVPN";
}


BString
OpenVPNBackend::LocalIP() const
{
	return fLocalIP;
}


BString
OpenVPNBackend::RemoteIP() const
{
	return fRemoteIP;
}


BString
OpenVPNBackend::Carrier() const
{
	return fRoutesInstalled ? fOrigGatewayIface : BString();
}


void
OpenVPNBackend::SetCredentials(const BString& user, const BString& pass)
{
	BAutolock guard(fCredentialsLock);
	fAuthUsername = user;
	fAuthPassword = pass;
}


void
OpenVPNBackend::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgInternalEvent:
		{
			OpenVPNEvent event;
			int32 type = OPENVPN_EVENT_UNKNOWN;
			int32 mapped = (int32)VPN_STATE_ERROR;
			int64 bytesIn = 0, bytesOut = 0;
			const char* raw = "";
			const char* stateName = "";
			const char* stateDetail = "";
			const char* localIP = "";
			const char* remoteIP = "";
			const char* realm = "";
			const char* msg = "";

			message->FindInt32("type", &type);
			message->FindInt32("mapped", &mapped);
			message->FindInt64("bytesIn", &bytesIn);
			message->FindInt64("bytesOut", &bytesOut);
			message->FindString("raw", &raw);
			message->FindString("stateName", &stateName);
			message->FindString("stateDetail", &stateDetail);
			message->FindString("localIP", &localIP);
			message->FindString("remoteIP", &remoteIP);
			message->FindString("realm", &realm);
			message->FindString("message", &msg);

			event.type = (OpenVPNEventType)type;
			event.mappedState = (VPNState)mapped;
			event.bytesIn = (uint64_t)bytesIn;
			event.bytesOut = (uint64_t)bytesOut;
			event.raw = raw;
			event.stateName = stateName;
			event.stateDetail = stateDetail;
			event.localIP = localIP;
			event.remoteIP = remoteIP;
			event.realm = realm;
			event.message = msg;

			_HandleManagementEvent(event);
			break;
		}

		case kMsgTryMgmtConnect:
			_TryMgmtConnect();
			break;

		case kMsgRouteRetry:
			_HandleRouteRetry();
			break;

		case kMsgRouteWatch:
			_HandleRouteWatch();
			break;

		case kMsgServerLookup:
			if (fRoutesInstalled && fResolvingSince == 0)
				fResolvingSince = system_time();
			break;

		case kMsgServerAddress:
		{
			// While our routes are in place, a server without its own route
			// would only be reachable through the tunnel that is down.
			const char* address = NULL;
			fResolvingSince = 0;
			if (fRoutesInstalled && !fStopRequested
					&& message->FindString("address", &address) == B_OK) {
				_PinServer(address);
			}
			break;
		}

		case kMsgReaderExited:
			// The reader is gone; tear the rest down and report Disconnected
			// (unless we already landed on ERROR from a FATAL/AUTH_FAILED).
			_Cleanup(true);
			if (fState != VPN_STATE_ERROR)
				_SetState(VPN_STATE_DISCONNECTED);
			break;

		// kMsgLogLine is no longer dispatched: the stderr reader scans and
		// echoes log lines on its own thread (see _RunStderrLoop). Kept out
		// of the switch deliberately so a stray message routes to the
		// default branch and gets logged.

		default:
			VPNBackend::MessageReceived(message);
			break;
	}
}


// --- lifecycle -------------------------------------------------------------

bool
OpenVPNBackend::_CreateMgmtPasswordFile()
{
	// 32 hex chars of entropy is plenty for a one-shot local secret.
	uint8 random[16];
	int randomFd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	bool haveRandom = randomFd >= 0
		&& read(randomFd, random, sizeof(random)) == (ssize_t)sizeof(random);
	if (randomFd >= 0)
		close(randomFd);
	if (!haveRandom)
		return false;
	char token[33];
	for (int i = 0; i < 16; i++)
		snprintf(token + 2 * i, 3, "%02x", random[i]);
	fMgmtPassword = token;

	// mkstemp() picks a unique name AND opens the fd 0600, which avoids the
	// classic "predictable temp name" race. We write the token + newline
	// (openvpn requires the trailing \n) and unlink on _Cleanup().
	char path[] = "/tmp/sotoportego.mgmtXXXXXX";
	int fd = mkstemp(path);
	if (fd < 0) {
		fprintf(stderr, "[OpenVPN] mkstemp failed: %s\n", strerror(errno));
		fMgmtPassword = "";
		return false;
	}
	std::string line(token);
	line.push_back('\n');
	ssize_t wrote = write(fd, line.data(), line.size());
	close(fd);
	if (wrote != (ssize_t)line.size()) {
		unlink(path);
		fMgmtPassword = "";
		return false;
	}
	fMgmtPasswordFile = path;
	return true;
}


void
OpenVPNBackend::_RemoveMgmtPasswordFile()
{
	if (fMgmtPasswordFile.Length() > 0) {
		unlink(fMgmtPasswordFile.String());
		fMgmtPasswordFile = "";
	}
	fMgmtPassword = "";
}


bool
OpenVPNBackend::_SpawnOpenVPN(const VPNProfile& profile)
{
	// Pick a port now so the same string can go into the argv. A real
	// collision is rare and surfaces as a connect failure below.
	fMgmtPort = kMgmtPortBase + (rand() % kMgmtPortSpread);
	char portStr[16];
	snprintf(portStr, sizeof(portStr), "%d", fMgmtPort);

	// Random per-session password gating the management socket. Without
	// this any local process can connect to 127.0.0.1:<fMgmtPort> and drive
	// openvpn (signal SIGTERM, swap our credentials, read tunnel events).
	if (!_CreateMgmtPasswordFile()) {
		fprintf(stderr,
			"[OpenVPN] could not write management password file\n");
		return false;
	}

	// Build argv. posix_spawnp wants char*; the strings live for the
	// duration of the call only, so casting away const here is fine.
	//
	// --management ... <pwfile> tells openvpn to read the first line of
	// pwfile and require it as the first command on the socket -- so the
	// daemon's first send is the password, NOT 'state on'.
	//
	// --route-noexec keeps openvpn out of the routing table; the Haiku
	// port adds every pushed route on the underlying physical interface
	// (e.g. wifi) instead of on the tun slot, so redirect-gateway routes
	// land on wifi and tunnel traffic disappears. _EnsureRoutes()
	// re-applies the right routes once CONNECTED arrives and
	// _ScanLogLine has captured ROUTE_GATEWAY + PUSH_REPLY from the
	// child's stderr.
	//
	// --ifconfig-noexec keeps openvpn from re-running ifconfig on the
	// tunnel device; we already brought the slot up ourselves in
	// Connect() and we re-issue ifconfig with the pushed local/peer IPs
	// in _HandleManagementEvent when CONNECTED arrives.
	// --dev-node points openvpn at the character device the Haiku tunnel
	// add-on publishes when we did `ifconfig tun/N up` above. Without it
	// open_tun() falls back to the BSD-style dynamic guess ("/dev/tun0",
	// "/dev/tun1", ...), none of which exist on Haiku (the path has a slash:
	// /dev/tun/N), and openvpn dies with "Cannot allocate TUN/TAP dev
	// dynamically" before its management socket is even open.
	char* argv[] = {
		(char*)"openvpn",
		(char*)"--config", (char*)profile.fConfigPath.String(),
		(char*)"--dev-node", (char*)fTunNode.String(),
		(char*)"--management", (char*)"127.0.0.1", portStr,
			(char*)fMgmtPasswordFile.String(),
		(char*)"--management-hold",
		(char*)"--management-query-passwords",
		(char*)"--route-noexec",
		(char*)"--ifconfig-noexec",
		// Cap the TCP MSS so each tunnelled segment fits comfortably
		// inside the carrier link's MTU after our own header overhead.
		// Without this Haiku's TCP stack returns partial sends from
		// time to time (`TCP/UDP packet was truncated/expanded on
		// write`), which openvpn treats as a fatal error and triggers
		// a soft restart -- the symptom is a session that drops every
		// few minutes when the Wi-Fi is even mildly stressed. 1300
		// leaves headroom for 60 bytes of TCP/IP plus our tunnel
		// framing on a standard 1500-byte path.
		(char*)"--mssfix", (char*)"1300",
		// Keep the tun device open across openvpn's own soft restarts
		// (ping-restart, a reset TCP carrier, ...). Without it openvpn
		// closes and reopens /dev/tun/N on every restart, and the routes
		// we bound to the interface can vanish with it: after the restart
		// the session reports CONNECTED again while traffic no longer goes
		// through the tunnel. The route watchdog below catches that case
		// too, but not tearing the device down in the first place keeps
		// the restart window fail-closed.
		(char*)"--persist-tun",
		// While openvpn reconnects, the names are still looked up in the
		// tunnel that is down. Look the server up before it starts. Not with
		// more than one: openvpn would wait forever for a name that doesn't
		// exist any more instead of trying the next one.
		(char*)"--verb", (char*)"3",
		(char*)(fServerCount == 1 ? "--preresolve" : NULL),
		NULL
	};

	// We used to fork()+execvp() so the child could close every inherited
	// descriptor by hand, because the BApplication leaves a non-trivial
	// number of internal fds open and at least one of them stalls openvpn
	// right after `hold release`. The fork worked but broke time(2) inside
	// the child: openvpn ended up timestamping its log lines (and verifying
	// TLS certs) at epoch 1230768399 -- 2009-01-01 -- which made every
	// modern Let's Encrypt-signed peer cert look "not yet valid".
	//
	// The fix is to never inherit those fds in the first place: every long
	// lived fd we open (management socket, log pipe read end, any other
	// helper) gets FD_CLOEXEC, the log pipe write end is duped onto BOTH
	// STDOUT_FILENO and STDERR_FILENO via posix_spawn_file_actions, and we
	// can drop the fork in favour of posix_spawnp() again. No fork from a
	// multi-threaded BApp = no broken time in the child.
	//
	// IMPORTANT: openvpn's timestamped log lines (`ROUTE_GATEWAY`,
	// `PUSH_REPLY`, the version banner, ...) go to STDOUT, not stderr --
	// so we *must* capture stdout, otherwise _ScanLogLine never sees the
	// values it needs for the route fix-up. Stderr only ever gets the
	// option-parse errors. We pipe both onto the same fd so the reader
	// thread doesn't have to multiplex two streams.
	int logPipe[2];
	if (pipe(logPipe) != 0) {
		fprintf(stderr, "[OpenVPN] pipe failed: %s\n", strerror(errno));
		return false;
	}
	// Read end stays in the parent only; we keep it FD_CLOEXEC so the next
	// posix_spawn doesn't leak it. The write end is intentionally NOT
	// FD_CLOEXEC: the file_actions below dup it onto the child's stdio
	// fds and then close the original write fd.
	fcntl(logPipe[0], F_SETFD, FD_CLOEXEC);

	posix_spawn_file_actions_t actions;
	if (posix_spawn_file_actions_init(&actions) != 0) {
		close(logPipe[0]);
		close(logPipe[1]);
		return false;
	}
	// Send openvpn's stdin to /dev/null so it never tries to read from the
	// daemon's terminal; route both stdout and stderr onto our pipe.
	posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null",
		O_RDONLY, 0);
	posix_spawn_file_actions_adddup2(&actions, logPipe[1], STDOUT_FILENO);
	posix_spawn_file_actions_adddup2(&actions, logPipe[1], STDERR_FILENO);
	posix_spawn_file_actions_addclose(&actions, logPipe[1]);

	pid_t pid = -1;
	int rc = posix_spawnp(&pid, "openvpn", &actions, NULL, argv, environ);
	posix_spawn_file_actions_destroy(&actions);

	if (rc != 0) {
		fprintf(stderr, "[OpenVPN] posix_spawnp failed: %s\n", strerror(rc));
		close(logPipe[0]);
		close(logPipe[1]);
		return false;
	}

	// Parent: drop the write end so the read end sees EOF when openvpn
	// exits; keep the read end for the log-reader thread.
	close(logPipe[1]);
	fStderrFd = logPipe[0];

	fPid = pid;
	printf("[OpenVPN] spawned openvpn pid=%d mgmt=127.0.0.1:%d\n",
		(int)fPid, fMgmtPort);
	return true;
}


void
OpenVPNBackend::_BeginMgmtConnect()
{
	fMgmtAttempt = 0;
	_StopMgmtPoll();

	// A repeating runner drives one probe every kMgmtConnectInterval; the
	// handler stops it on success, failure, or cancel. All ticks land on the
	// looper, so the whole connect sequence stays single-threaded -- no locks
	// on fSocket/fPid/fState, matching the rest of the backend.
	BMessage tick(kMsgTryMgmtConnect);
	fMgmtPoll = new BMessageRunner(BMessenger(this), &tick, kMgmtConnectInterval);
	if (fMgmtPoll == NULL || fMgmtPoll->InitCheck() != B_OK) {
		_StopMgmtPoll();
		_Cleanup(true);
		_SetState(VPN_STATE_ERROR, "could not start management poll");
		return;
	}

	// Fire the first probe now rather than waiting a full interval; the runner
	// covers every retry after that. PostMessage keeps it on the looper thread.
	if (Looper() != NULL)
		Looper()->PostMessage(kMsgTryMgmtConnect, this);
}


void
OpenVPNBackend::_TryMgmtConnect()
{
	// A tick can still be queued after we already stopped the runner (deleting
	// a BMessageRunner doesn't unsend an in-flight message); ignore stragglers.
	if (fMgmtPoll == NULL)
		return;

	// Disconnect() landed between probes. This is the cancellation the old
	// blocking loop could never honour: back then the looper was stuck inside
	// Connect() and could not dispatch Disconnect at all.
	if (fStopRequested) {
		_StopMgmtPoll();
		_Cleanup(true);
		_SetState(VPN_STATE_DISCONNECTED, "cancelled");
		return;
	}

	// openvpn died before its management socket came up (bad --dev-node, bad
	// .ovpn, missing cert, exec failure). exit=127 means execvp failed; a
	// signal usually means a crash. The stderr reader has already echoed the
	// real reason on its own thread.
	int status = 0;
	pid_t reaped = waitpid(fPid, &status, WNOHANG);
	if (reaped == fPid) {
		if (WIFEXITED(status)) {
			int code = WEXITSTATUS(status);
			fprintf(stderr,
				"[OpenVPN] child exited before management was ready "
				"(exit=%d%s)\n", code,
				code == 127 ? "; openvpn binary not found?" : "");
		} else if (WIFSIGNALED(status)) {
			fprintf(stderr,
				"[OpenVPN] child exited before management was ready "
				"(killed by signal %d)\n", WTERMSIG(status));
		} else {
			fprintf(stderr,
				"[OpenVPN] child exited before management was ready "
				"(status=0x%x)\n", status);
		}
		fPid = -1;
		_StopMgmtPoll();
		_Cleanup(true);
		_SetState(VPN_STATE_ERROR, "openvpn exited before management was ready");
		return;
	}

	// One non-blocking probe. On loopback a not-yet-listening port fails fast
	// with ECONNREFUSED, so this never stalls the looper.
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd >= 0) {
		// Keep this fd out of every subsequent posix_spawn we do; otherwise a
		// child like `route` or `ifconfig` could inherit a live socket to the
		// management interface.
		fcntl(fd, F_SETFD, FD_CLOEXEC);

		struct sockaddr_in addr;
		memset(&addr, 0, sizeof(addr));
		addr.sin_family = AF_INET;
		addr.sin_port = htons(fMgmtPort);
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

		if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
			fSocket = fd;
			_StopMgmtPoll();
			_OnMgmtConnected();
			return;
		}
		close(fd);
	}

	if (++fMgmtAttempt >= kMgmtConnectAttempts) {
		_StopMgmtPoll();
		_Cleanup(true);
		_SetState(VPN_STATE_ERROR, "could not reach openvpn management port");
	}
	// Otherwise the runner fires again after kMgmtConnectInterval.
}


void
OpenVPNBackend::_OnMgmtConnected()
{
	// FIRST line on the socket MUST be the random session password from the
	// file we passed via `--management ... <pwfile>`. openvpn closes the
	// connection on any other first input. This is what stops a local process
	// that races us to 127.0.0.1:<fMgmtPort> from driving the tunnel (signal
	// SIGTERM, sniff credentials, swap state).
	_SendCommand(fMgmtPassword.String());

	// Subscribe to state and throughput, then let openvpn move past the
	// management-hold gate. ROUTE_GATEWAY and PUSH_REPLY -- the values
	// _ScanLogLine needs for the route fix-up -- are NOT collected via
	// `log on` (it deadlocks openvpn on Haiku right after `hold release`)
	// but via the stderr pipe wired up by _StartStderrReader().
	//
	// openvpn 2.6 on Haiku, with --management-query-passwords in play, can
	// re-enter the management hold AFTER the first release (the management
	// log shows "SUCCESS: hold release succeeded" immediately followed by
	// a fresh ">HOLD:Waiting for hold release:0"). `hold off` sets the
	// "no more holds" flag but doesn't release any in-flight one; the reader
	// loop catches each >HOLD: and replies with `hold release`, so the
	// connection keeps moving.
	_SendCommand("state on");
	_SendCommand("bytecount 1");
	_SendCommand("hold off");
	_SendCommand("hold release");

	_StartReader();
}


void
OpenVPNBackend::_StopMgmtPoll()
{
	delete fMgmtPoll;
	fMgmtPoll = NULL;
}


void
OpenVPNBackend::_StartReader()
{
	fReader = spawn_thread(_ReaderEntry, "openvpn-reader",
		B_NORMAL_PRIORITY, this);
	if (fReader < B_OK) {
		fReader = -1;
		fprintf(stderr, "[OpenVPN] spawn_thread failed\n");
		_Cleanup(true);
		_SetState(VPN_STATE_ERROR, "could not start reader thread");
		return;
	}
	resume_thread(fReader);
}


void
OpenVPNBackend::_StartStderrReader()
{
	if (fStderrFd < 0)
		return;
	fStderrReader = spawn_thread(_StderrReaderEntry, "openvpn-stderr",
		B_NORMAL_PRIORITY, this);
	if (fStderrReader < B_OK) {
		fprintf(stderr, "[OpenVPN] spawn_thread (stderr) failed\n");
		fStderrReader = -1;
		return;
	}
	resume_thread(fStderrReader);
}


int32
OpenVPNBackend::_ReaderEntry(void* self)
{
	return ((OpenVPNBackend*)self)->_RunReaderLoop();
}


int32
OpenVPNBackend::_StderrReaderEntry(void* self)
{
	return ((OpenVPNBackend*)self)->_RunStderrLoop();
}


int32
OpenVPNBackend::_RunStderrLoop()
{
	// Each line is handled entirely on this thread:
	//   * echoed to the daemon's stderr so the log is visible even when
	//     the looper is busy in Connect() (a fast openvpn crash would
	//     otherwise look like a bare "child exited" with no reason);
	//   * fed to _ScanLogLine, which behind fScanLock harvests
	//     ROUTE_GATEWAY / PUSH_REPLY for the route fix-up.
	// Crucially we do NOT round-trip through the looper for this: while
	// Connect() is running on the looper, the management reader can race
	// us with a CONNECTED event that arrives at the looper queue before
	// our log lines do, and _EnsureRoutes would then see empty fields.
	char buffer[kReaderBufferSize];
	std::string line;
	while (true) {
		ssize_t got = read(fStderrFd, buffer, sizeof(buffer));
		if (got < 0 && errno == EINTR)
			continue;
		if (got <= 0)
			break;
		for (ssize_t i = 0; i < got; i++) {
			char c = buffer[i];
			if (c == '\n') {
				if (!line.empty()) {
					fprintf(stderr, "[OpenVPN] %s\n", line.c_str());
					fflush(stderr);
					_ScanLogLine(line);
				}
				line.clear();
			} else if (c != '\r') {
				line += c;
			}
		}
	}
	// openvpn occasionally dies without flushing a trailing newline; print
	// whatever we collected so the reason isn't lost.
	if (!line.empty()) {
		fprintf(stderr, "[OpenVPN] %s\n", line.c_str());
		fflush(stderr);
		_ScanLogLine(line);
	}
	return B_OK;
}


int32
OpenVPNBackend::_RunReaderLoop()
{
	char buffer[kReaderBufferSize];
	while (true) {
		ssize_t got = recv(fSocket, buffer, sizeof(buffer), 0);
		if (got < 0 && errno == EINTR) {
			// A signal interrupted the syscall; keep listening.
			continue;
		}
		if (got <= 0)
			break;

		std::string chunk(buffer, (size_t)got);
		std::vector<OpenVPNEvent> events = fManagement.Feed(chunk);
		for (size_t i = 0; i < events.size(); i++) {
			// Credentials and hold-release are answered right here on the
			// I/O thread so we stay responsive to openvpn's prompts;
			// everything else gets dispatched to the looper.
			const OpenVPNEvent& event = events[i];
			if (event.type == OPENVPN_EVENT_PASSWORD_REQUEST) {
				// Snapshot the credentials under the lock -- SetCredentials()
				// / _Cleanup() can rewrite these BStrings from the looper
				// thread, and a BString read racing a write is unsafe.
				BString user, pass;
				{
					BAutolock guard(fCredentialsLock);
					user = fAuthUsername;
					pass = fAuthPassword;
				}
				if (user.Length() > 0) {
					// Build with std::string, not a fixed char[1024]: a long
					// password or realm would otherwise be silently truncated
					// into a wrong management command and fail auth with no
					// hint why.
					std::string userCmd = "username \"" + event.realm + "\" \""
						+ escape_arg(user) + "\"";
					_SendCommand(userCmd.c_str());
					std::string passCmd = "password \"" + event.realm + "\" \""
						+ escape_arg(pass) + "\"";
					_SendCommand(passCmd.c_str());
				}
			} else if (event.type == OPENVPN_EVENT_HOLD) {
				// We already sent `hold off` at startup, so we should not
				// normally see this. If openvpn does emit a hold (some
				// reconnect paths can), release it -- otherwise the daemon
				// would sit waiting for a release that never comes.
				_SendCommand("hold release");
			}
			_PostEvent(event);
		}
	}

	BMessenger(this).SendMessage(kMsgReaderExited);
	return B_OK;
}


void
OpenVPNBackend::_Cleanup(bool wait)
{
	// Cancel any in-flight management-connect poll first, so a straggling
	// tick can't fire a second teardown or spawn a reader after we're gone.
	// Same for the route retry/watchdog: they must not re-add tunnel routes
	// while we're restoring the carrier's.
	_StopMgmtPoll();
	_StopRouteRetry();
	_StopRouteWatch();
	fTunAddressPending = false;

	if (fSocket >= 0) {
		// Closing kicks any blocked recv() in the reader thread, if it is
		// still alive.
		shutdown(fSocket, SHUT_RDWR);
		close(fSocket);
		fSocket = -1;
	}

	if (fStderrFd >= 0) {
		// Closing makes the stderr-reader's read() return 0 next iteration
		// so the thread can exit without us having to send it a signal.
		close(fStderrFd);
		fStderrFd = -1;
	}

	if (fReader > 0 && wait) {
		status_t exitCode = 0;
		wait_for_thread(fReader, &exitCode);
		fReader = -1;
	}

	if (fStderrReader > 0 && wait) {
		status_t exitCode = 0;
		wait_for_thread(fStderrReader, &exitCode);
		fStderrReader = -1;
	}

	if (fPid > 0) {
		// Give openvpn a moment to wind down on its own; if it doesn't,
		// escalate to SIGTERM and then SIGKILL.
		int status = 0;
		pid_t reaped = -1;
		for (int i = 0; i < 20; i++) {
			reaped = waitpid(fPid, &status, WNOHANG);
			if (reaped == fPid)
				break;
			snooze(100000);
		}
		if (reaped != fPid) {
			kill(fPid, SIGTERM);
			for (int i = 0; i < 10; i++) {
				reaped = waitpid(fPid, &status, WNOHANG);
				if (reaped == fPid)
					break;
				snooze(100000);
			}
		}
		if (reaped != fPid) {
			kill(fPid, SIGKILL);
			waitpid(fPid, &status, 0);
		}
		printf("[OpenVPN] reaped openvpn pid=%d\n", (int)fPid);
		fPid = -1;
	}

	// Drop the routes we installed in _EnsureRoutes BEFORE tearing the tun
	// device down, otherwise the route command can fail when the interface
	// is already gone.
	_RemoveRoutes();

	// Tear the tun slot we used out of the interface list entirely.
	// `ifconfig <iface> down` only deactivates it -- the interface stays
	// around with whatever IP openvpn pushed onto it, and the next Connect
	// would inherit a stale address. `--delete` removes the interface; the
	// kernel tunnel add-on republishes it next time we ifconfig it up.
	if (fTunInterface.Length() > 0) {
		const char* const ifconfigDelete[] = {
			"ifconfig", "--delete", fTunInterface.String(), NULL
		};
		TunDevice::RunIfconfig(ifconfigDelete);
	}

	fLocalIP = "";
	{
		BAutolock guard(fCredentialsLock);
		fAuthUsername = "";
		fAuthPassword = "";
	}
	// Clearing the harvest fields races with the stderr-reader thread on
	// every reconnect; take fScanLock so a stale line in flight doesn't
	// land in the next session.
	{
		BAutolock guard(fScanLock);
		fOrigGateway = "";
		fOrigGatewayIface = "";
		fTunPeer = "";
	}
	fTunInterface = "";
	fTunNode = "";
	_RemoveMgmtPasswordFile();
}


// --- protocol --------------------------------------------------------------

void
OpenVPNBackend::_SendCommand(const char* line)
{
	if (line == NULL)
		return;

	// Serialize with any concurrent send from the other thread: _SendCommand
	// is called from both the looper (Disconnect, _OnMgmtConnected) and the
	// reader thread (answering >PASSWORD/>HOLD), and two interleaved sends
	// would splice two commands into one corrupt line.
	BAutolock guard(fSendLock);
	if (fSocket < 0)
		return;

	// Build the framed line once so a partial send can be resumed from the
	// right offset. Management is line-oriented: if we only send half, the
	// remote interprets a corrupted command and we lose protocol sync.
	size_t length = strlen(line);
	std::string framed;
	framed.reserve(length + 1);
	framed.append(line, length);
	framed.push_back('\n');

	const char* data = framed.data();
	size_t remaining = framed.size();
	while (remaining > 0) {
		// MSG_NOSIGNAL stops a broken pipe from killing the whole daemon
		// when openvpn disappears mid-write; the EPIPE return is enough.
		ssize_t wrote = send(fSocket, data, remaining, MSG_NOSIGNAL);
		if (wrote > 0) {
			data += wrote;
			remaining -= (size_t)wrote;
			continue;
		}
		if (wrote < 0 && errno == EINTR)
			continue;
		// Any other error (EPIPE, ECONNRESET, EBADF, ...) means the socket
		// is gone; the reader thread will see EOF and unwind.
		break;
	}
}


void
OpenVPNBackend::_PostEvent(const OpenVPNEvent& event)
{
	BMessage message(kMsgInternalEvent);
	message.AddInt32("type", (int32)event.type);
	message.AddInt32("mapped", (int32)event.mappedState);
	message.AddInt64("bytesIn", (int64)event.bytesIn);
	message.AddInt64("bytesOut", (int64)event.bytesOut);
	message.AddString("raw", event.raw.c_str());
	message.AddString("stateName", event.stateName.c_str());
	message.AddString("stateDetail", event.stateDetail.c_str());
	message.AddString("localIP", event.localIP.c_str());
	message.AddString("remoteIP", event.remoteIP.c_str());
	message.AddString("realm", event.realm.c_str());
	message.AddString("message", event.message.c_str());
	BMessenger(this).SendMessage(&message);
}


void
OpenVPNBackend::_HandleManagementEvent(const OpenVPNEvent& event)
{
	switch (event.type) {
		case OPENVPN_EVENT_STATE:
			// openvpn sends >STATE:EXITING just before it dies; if we have
			// already recorded a more specific error (auth-failed, fatal),
			// keep that as the visible state instead of overwriting it with
			// a generic Disconnected.
			if (event.mappedState == VPN_STATE_DISCONNECTED
					&& fState == VPN_STATE_ERROR) {
				break;
			}
			if (event.mappedState == VPN_STATE_CONNECTED) {
				fStats.fConnectedSince = time(NULL);
				if (!event.localIP.empty())
					fLocalIP = event.localIP.c_str();
				if (!event.remoteIP.empty())
					fRemoteIP = event.remoteIP.c_str();

				// The Haiku openvpn port runs `/bin/ifconfig tun inet
				// <ip> <peer> ...` itself, but it passes the unqualified
				// "tun" name and ifconfig rejects it with "No such
				// device". --ifconfig-noexec keeps openvpn out of our
				// way; we do the call ourselves with the slot we own.
				fTunAddressPending = !_ConfigureTunAddress();

				// event.remoteIP is the VPN server's public IP. On a soft
				// restart it can differ from the previous session's (a
				// multi-remote profile, a round-robin hostname), so the
				// server pin is re-checked on every CONNECTED, not only
				// the first one.
				BString serverIP(event.remoteIP.c_str());
				if (serverIP.Length() == 0)
					serverIP = fInstalledServerIP;

				// Do NOT tell clients "Connected" before the tunnel really
				// owns the default route. Reporting it first is how a
				// session ended up showing Connected while traffic went
				// out on the carrier in the clear.
				const char* detail = event.stateDetail.empty()
					? NULL : event.stateDetail.c_str();
				if (fTunAddressPending || !_EnsureRoutes(serverIP)) {
					_StartRouteRetry(serverIP, detail);
					break;
				}
				_StopRouteRetry();
				fPendingDetail = detail != NULL ? detail : "";
				_ReportConnected();
				break;
			}
			// Any other state supersedes a CONNECTED we were holding back.
			_StopRouteRetry();
			_SetState(event.mappedState,
				event.stateDetail.empty() ? NULL : event.stateDetail.c_str());
			break;

		case OPENVPN_EVENT_BYTECOUNT:
			fStats.fBytesIn = event.bytesIn;
			fStats.fBytesOut = event.bytesOut;
			NotifyStats(fStats);
			break;

		case OPENVPN_EVENT_PASSWORD_REQUEST:
			printf("[OpenVPN] credentials requested for realm '%s'\n",
				event.realm.c_str());
			if (fAuthUsername.Length() == 0) {
				// No credentials in hand and the daemon has no UI of its
				// own; openvpn will time out and exit, which we'll surface
				// via the FATAL / process-exit path.
				_SetState(VPN_STATE_AUTHENTICATING,
					"credentials required but none provided");
			}
			break;

		case OPENVPN_EVENT_AUTH_FAILED:
			_SetState(VPN_STATE_ERROR, "authentication failed");
			break;

		case OPENVPN_EVENT_FATAL:
			_SetState(VPN_STATE_ERROR,
				event.message.empty() ? "fatal error" : event.message.c_str());
			break;

		case OPENVPN_EVENT_LOG:
		case OPENVPN_EVENT_INFO:
			if (!event.message.empty()) {
				printf("[OpenVPN] %s\n", event.message.c_str());
				_ScanLogLine(event.message);
			}
			break;

		default:
			break;
	}
}


void
OpenVPNBackend::_SetState(VPNState state, const char* detail)
{
	fState = state;
	printf("[OpenVPN] state -> %s%s%s\n", vpn_state_name(state),
		detail != NULL ? ": " : "", detail != NULL ? detail : "");
	NotifyStateChanged(state, detail);
}


// --- log scanning and route fix-up ----------------------------------------

// Lift the first whitespace-delimited token starting at `pos` out of `s`.
// Stops at any of " \t,'\"". Returns the token (possibly empty).
static std::string
take_token(const std::string& s, size_t pos)
{
	while (pos < s.length() && (s[pos] == ' ' || s[pos] == '\t'))
		pos++;
	size_t end = pos;
	while (end < s.length()) {
		char c = s[end];
		if (c == ' ' || c == '\t' || c == ',' || c == '\'' || c == '"'
				|| c == '\n' || c == '\r') {
			break;
		}
		end++;
	}
	return s.substr(pos, end - pos);
}


void
OpenVPNBackend::_ScanLogLine(const std::string& line)
{
	// Called from BOTH the stderr-reader thread (per-line, before any of it
	// reaches the looper) AND the looper itself when a >LOG:... shows up on
	// the management socket. fScanLock is what keeps those two paths from
	// stepping on the BString assignments below; the CONNECTED handler on
	// the looper takes the same lock to snapshot the harvested values.
	BAutolock guard(fScanLock);

	fOptions.ScanLogLine(line);

	std::string server = server_address(line);
	// Taken from the log: the management socket only gets it after the lookup.
	if (line.find(">STATE:") != std::string::npos
			&& line.find(",RESOLVE,") != std::string::npos) {
		BMessenger(this).SendMessage(kMsgServerLookup);
	}
	if (!server.empty()) {
		BMessage message(kMsgServerAddress);
		message.AddString("address", server.c_str());
		BMessenger(this).SendMessage(&message);
	}

	// openvpn prints the underlying default route once it has worked out
	// where to send tunnel packets:
	//   ROUTE_GATEWAY 192.168.188.1 IFACE=/dev/net/iprowifi4965/0
	if (fOrigGateway.Length() == 0) {
		size_t pos = line.find("ROUTE_GATEWAY ");
		if (pos != std::string::npos) {
			std::string gw = take_token(line, pos + 14);
			size_t ifacePos = line.find("IFACE=", pos);
			std::string iface;
			if (ifacePos != std::string::npos)
				iface = take_token(line, ifacePos + 6);
			if (!gw.empty() && !iface.empty()) {
				fOrigGateway = gw.c_str();
				fOrigGatewayIface = iface.c_str();
				printf("[OpenVPN] captured default route: %s via %s\n",
					fOrigGateway.String(), fOrigGatewayIface.String());
			}
		}
	}

	// We take the other end of the tunnel from EVERY push, not just the first
	// one: when openvpn does a soft restart (e.g. ping-restart fires) the
	// server can hand out a fresh one. With the old one the default route would
	// aim at a dead address, the keepalives would never reach the server, and
	// we'd be stuck in a reconnect loop.
	std::string peer = fOptions.Peer();
	if (!peer.empty() && fTunPeer != peer.c_str()) {
		fTunPeer = peer.c_str();
		printf("[OpenVPN] captured tunnel peer: %s\n", fTunPeer.String());
	}
}


// A default route belongs to the tunnel when it sits on our tun slot -- or,
// should `route` spell the interface differently than ifconfig does, when its
// next-hop is the in-tunnel peer (an address only reachable through the tun).
static bool
is_tunnel_route(const TunDevice::DefaultRoute& route, const BString& tunIface,
	const BString& tunPeer)
{
	if (tunIface.Length() > 0 && route.iface == tunIface)
		return true;
	return tunPeer.Length() > 0 && route.gateway == tunPeer;
}


bool
OpenVPNBackend::_ConfigureTunAddress()
{
	BString tunPeer;
	{
		BAutolock guard(fScanLock);
		tunPeer = fTunPeer;
	}
	if (fTunInterface.Length() == 0 || fLocalIP.Length() == 0
			|| tunPeer.Length() == 0) {
		return false;
	}
	const char* const ifconfigUp[] = {
		"ifconfig", fTunInterface.String(), "inet",
		fLocalIP.String(), tunPeer.String(),
		"mtu", "1500", "up", NULL
	};
	TunDevice::RunIfconfig(ifconfigUp);
	return true;
}


bool
OpenVPNBackend::_EnsureRoutes(const BString& vpnServerIP)
{
	// Snapshot the values harvested off the stderr stream behind
	// fScanLock. We make local copies so the rest of this routine -- with
	// its many TunDevice::RunRoute() calls -- can stay outside the lock.
	BString origGateway;
	BString origGatewayIface;
	BString tunPeer;
	{
		BAutolock guard(fScanLock);
		origGateway = fOrigGateway;
		origGatewayIface = fOrigGatewayIface;
		tunPeer = fTunPeer;
	}

	// openvpn's ROUTE_GATEWAY line is the preferred source for the carrier
	// route, but if it never made it through the log pipe read the table
	// ourselves -- as long as the tunnel hasn't taken the default over yet
	// (then the only default left would be ours, not the carrier's).
	if ((origGateway.Length() == 0 || origGatewayIface.Length() == 0)
			&& !fRoutesInstalled) {
		BString gateway, iface;
		if (TunDevice::DefaultGateway(gateway, iface)
				&& iface != fTunInterface) {
			origGateway = gateway;
			origGatewayIface = iface;
			BAutolock guard(fScanLock);
			fOrigGateway = gateway;
			fOrigGatewayIface = iface;
			printf("[OpenVPN] carrier route read from the table: %s via %s\n",
				gateway.String(), iface.String());
		}
	}

	// All of these are needed -- without them we can't even guess at the
	// right route commands, so refuse rather than do something destructive.
	// The caller holds CONNECTED back and retries.
	if (origGateway.Length() == 0 || origGatewayIface.Length() == 0
			|| tunPeer.Length() == 0 || vpnServerIP.Length() == 0
			|| fTunInterface.Length() == 0) {
		fprintf(stderr,
			"[OpenVPN] routing info not complete yet "
			"(server=%s gw=%s iface=%s peer=%s)\n",
			vpnServerIP.String(), origGateway.String(),
			origGatewayIface.String(), tunPeer.String());
		return false;
	}

	_ChooseRouting();

	// Pin the VPN server to the carrier so openvpn's own UDP/TCP
	// packets don't try to flow back through the tunnel they're carrying.
	_PinServer(vpnServerIP);

	if (fCarriesAll)
		_RouteEverything();
	else
		_RouteNetworks();

	if (fInstalledTunPeer.Length() > 0 && fInstalledTunPeer != tunPeer) {
		_RemoveDnsRoutes();
		printf("[OpenVPN] tunnel peer changed: %s -> %s\n",
			fInstalledTunPeer.String(), tunPeer.String());
	}
	fInstalledTunPeer = tunPeer;
	fRoutesInstalled = true;

	// Persist the values _ApplyRestore would need so a crashed daemon can
	// undo this on its next launch. Best-effort.
	_WriteSessionFile();

	bool known = true;
	bool ok = _RoutesLookRight(&known);
	if (!known) {
		// Without a readable table we can only trust the commands above.
		fprintf(stderr, "[OpenVPN] cannot read the routing table to verify "
			"the tunnel routes\n");
		ok = true;
	}
	if (ok)
		_ApplyDns();
	return ok;
}


void
OpenVPNBackend::_ChooseRouting()
{
	std::vector<AllowedRoute> networks;
	bool all = true;
	if (fProfile.fRouting == PROFILE_ROUTING_PROFILE) {
		BString list;
		{
			BAutolock guard(fScanLock);
			all = fOptions.WantsAll();
			std::vector<std::string> found = fOptions.Networks();
			for (size_t i = 0; i < found.size(); i++)
				list << (i > 0 ? "," : "") << found[i].c_str();
		}
		// The halves of everything count as everything, and Haiku can't have
		// other routes that begin at 0.0.0.0.
		std::vector<BString> unused;
		WireGuardRoutes::ParseAllowedIPs(list, networks, unused);
		for (size_t i = 0; i < networks.size(); i++)
			all = all || networks[i].isDefault;
	}
	if (all)
		networks.clear();

	bool same = all == fCarriesAll && networks.size() == fNetworks.size();
	for (size_t i = 0; same && i < networks.size(); i++) {
		same = networks[i].net == fNetworks[i].net
			&& networks[i].mask == fNetworks[i].mask;
	}
	if (same)
		return;
	if (fRoutesInstalled) {
		printf("[OpenVPN] the server asks for other routes now\n");
		_RemoveRoutes();
	}
	fCarriesAll = all;
	fNetworks = networks;
	if (!all) {
		printf("[OpenVPN] only %d network(s) go through the tunnel\n",
			(int)networks.size());
	}
}


bool
OpenVPNBackend::_CarrierMoved(BString& gateway, BString& iface) const
{
	if (fCarriesAll)
		return fCarrierRoutes.UpdateGateway(gateway, iface);

	// The default route of the network is still in the table.
	BString currentGateway, currentIface;
	if (!TunDevice::DefaultGateway(currentGateway, currentIface)
			|| (currentGateway == gateway && currentIface == iface)) {
		return false;
	}
	gateway = currentGateway;
	iface = currentIface;
	return true;
}


// Tells the clients about a default route that came back around the tunnel.
void
OpenVPNBackend::_ReportRemovedRoute()
{
	BString iface = fCarrierRoutes.TakeRemoved();
	if (iface.Length() > 0)
		NotifyEvent(VPN_EVENT_ROUTE_REMOVED, iface.String());
}


void
OpenVPNBackend::_RouteNetworks()
{
	std::vector<RouteTable::Route> table;
	RouteTable::Read(false, table);
	BString peer;
	{
		BAutolock guard(fScanLock);
		peer = fTunPeer;
	}
	for (size_t i = 0; i < fNetworks.size(); i++) {
		bool present = false;
		for (size_t j = 0; j < table.size() && !present; j++) {
			present = table[j].iface == fTunInterface
				&& table[j].destination == fNetworks[i].net
				&& table[j].gateway == peer;
		}
		if (present)
			continue;
		const char* const add[] = {
			"route", "add", fTunInterface.String(), "inet",
			fNetworks[i].net.String(), "gw", peer.String(), "netmask",
			fNetworks[i].mask.String(), NULL
		};
		TunDevice::RunRoute(add);
	}
}


bool
OpenVPNBackend::_NetworksRouted(bool* known) const
{
	std::vector<RouteTable::Route> table;
	bool ok = RouteTable::Read(false, table);
	if (known != NULL)
		*known = ok;
	for (size_t i = 0; ok && i < fNetworks.size(); i++) {
		bool present = false;
		for (size_t j = 0; j < table.size() && !present; j++) {
			present = table[j].iface == fTunInterface
				&& table[j].destination == fNetworks[i].net;
		}
		if (!present) {
			fprintf(stderr, "[OpenVPN] no route to %s on %s\n",
				fNetworks[i].net.String(), fTunInterface.String());
			ok = false;
		}
	}
	return ok;
}


void
OpenVPNBackend::_RouteEverything()
{
	BString tunPeer;
	{
		BAutolock guard(fScanLock);
		tunPeer = fTunPeer;
	}

	// Remove every carrier default route. Two /1 halves on top of the
	// carrier /0 don't work: Haiku takes them for further default routes. So
	// the default has to be replaced outright -- and a default that came back
	// since (a DHCP renew, a network change) has to go again, or traffic leaks
	// around the tunnel. IPv6 too, which the tun can't carry.
	fCarrierRoutes.Remove(true, true);

	// Drop a tunnel default that still targets a previous session's
	// peer, then make sure one targets the current peer.
	std::vector<TunDevice::DefaultRoute> routes;
	bool haveTunDefault = false;
	if (TunDevice::ListDefaultRoutes(routes, true, false)) {
		for (size_t i = 0; i < routes.size(); i++) {
			if (routes[i].iface != fTunInterface)
				continue;
			if (routes[i].gateway == tunPeer)
				haveTunDefault = true;
			else
				TunDevice::DeleteDefaultRoute(routes[i]);
		}
	}

	if (!haveTunDefault) {
		const char* const addDefault[] = {
			"route", "add", fTunInterface.String(), "inet", "0.0.0.0",
			"gw", tunPeer.String(), "netmask", "0.0.0.0", NULL
		};
		TunDevice::RunRoute(addDefault);
	}
}


void
OpenVPNBackend::_PinServer(const BString& serverIP)
{
	BString gateway;
	BString iface;
	{
		BAutolock guard(fScanLock);
		gateway = fOrigGateway;
		iface = fOrigGatewayIface;
	}
	BString oldGateway(gateway);
	BString oldIface(iface);
	bool moved = _CarrierMoved(gateway, iface);
	bool present = TunDevice::HasHostRoute(serverIP, gateway, iface);
	if (!moved && present && serverIP == fInstalledServerIP)
		return;

	if (fInstalledServerIP.Length() > 0
			&& (moved || serverIP != fInstalledServerIP)) {
		TunDevice::DeleteHostRoute(fInstalledServerIP, oldGateway, oldIface);
	}
	if (!present)
		TunDevice::AddHostRoute(serverIP, gateway, iface);
	fInstalledServerIP = serverIP;
	if (moved) {
		printf("[OpenVPN] the network changed: now through %s on %s\n",
			gateway.String(), iface.String());
		NotifyEvent(VPN_EVENT_NETWORK, iface.String());
		BAutolock guard(fScanLock);
		fOrigGateway = gateway;
		fOrigGatewayIface = iface;
	}
	if (fRoutesInstalled)
		_WriteSessionFile();
}


bool
OpenVPNBackend::_ServerPinned() const
{
	BString gateway(fOrigGateway);
	BString iface(fOrigGatewayIface);
	return !_CarrierMoved(gateway, iface)
		&& TunDevice::HasHostRoute(fInstalledServerIP, gateway, iface);
}


void
OpenVPNBackend::_ApplyDns()
{
	std::vector<std::string> found;
	{
		BAutolock guard(fScanLock);
		found = fOptions.DnsServers();
	}
	TunnelDns::ServerList servers;
	bool wanted = fProfile.UsesVpnDns(fCarriesAll);
	for (size_t i = 0; wanted && i < found.size(); i++)
		TunnelDns::ParseServers(found[i].c_str(), servers);

	if (servers != fDnsServers) {
		_RemoveDnsRoutes();
		fDnsServers = servers;
		if (servers.empty() && wanted) {
			fprintf(stderr, "[OpenVPN] the VPN names no DNS server; names are "
				"still looked up as before\n");
		}
	}
	// The lookups stay inside even while something puts a default route back,
	// or when the server has an address of the local network.
	for (size_t i = 0; i < fDnsServers.size(); i++) {
		if (fDnsServers[i] != fInstalledServerIP
				&& !TunDevice::HasHostRoute(fDnsServers[i], fInstalledTunPeer,
					fTunInterface)) {
			TunDevice::AddHostRoute(fDnsServers[i], fInstalledTunPeer,
				fTunInterface);
			fDnsRoutesPeer = fInstalledTunPeer;
		}
	}
	TunnelDns::Set(fDnsServers);
}


void
OpenVPNBackend::_RemoveDnsRoutes()
{
	for (size_t i = 0; i < fDnsServers.size(); i++) {
		if (TunDevice::HasHostRoute(fDnsServers[i], fDnsRoutesPeer,
				fTunInterface)) {
			TunDevice::DeleteHostRoute(fDnsServers[i], fDnsRoutesPeer,
				fTunInterface);
		}
	}
}


bool
OpenVPNBackend::_RoutesLookRight(bool* known) const
{
	if (!fCarriesAll)
		return _NetworksRouted(known);

	std::vector<TunDevice::DefaultRoute> routes;
	if (!TunDevice::ListDefaultRoutes(routes, true, true)) {
		if (known != NULL)
			*known = false;
		return false;
	}
	if (known != NULL)
		*known = true;

	bool tunDefault = false;
	bool otherDefault = false;
	for (size_t i = 0; i < routes.size(); i++) {
		if (is_tunnel_route(routes[i], fTunInterface, fInstalledTunPeer))
			tunDefault = true;
		else {
			otherDefault = true;
			fprintf(stderr, "[OpenVPN] default route outside the tunnel: "
				"gw=%s iface=%s\n", routes[i].gateway.String(),
				routes[i].iface.String());
		}
	}
	if (!tunDefault) {
		fprintf(stderr, "[OpenVPN] no default route on %s\n",
			fTunInterface.String());
	}
	return tunDefault && !otherDefault;
}


void
OpenVPNBackend::_StartRouteRetry(const BString& vpnServerIP,
	const char* detail)
{
	_StopRouteRetry();
	fPendingServerIP = vpnServerIP;
	fPendingDetail = detail != NULL ? detail : "";
	fRouteRetryAttempt = 0;

	BMessage tick(kMsgRouteRetry);
	fRouteRetry = new BMessageRunner(BMessenger(this), &tick,
		kRouteRetryInterval);
	if (fRouteRetry == NULL || fRouteRetry->InitCheck() != B_OK) {
		_StopRouteRetry();
		_SetState(VPN_STATE_ERROR, "could not route traffic into the tunnel");
		Disconnect();
		return;
	}
	printf("[OpenVPN] tunnel is up but routes are not in place yet; "
		"holding back Connected\n");
}


void
OpenVPNBackend::_StopRouteRetry()
{
	delete fRouteRetry;
	fRouteRetry = NULL;
	fRouteRetryAttempt = 0;
}


void
OpenVPNBackend::_HandleRouteRetry()
{
	// Straggler tick after we already stopped the runner.
	if (fRouteRetry == NULL)
		return;
	if (fStopRequested) {
		_StopRouteRetry();
		return;
	}

	if (fTunAddressPending)
		fTunAddressPending = !_ConfigureTunAddress();

	if (!fTunAddressPending) {
		BString serverIP = fPendingServerIP;
		if (_EnsureRoutes(serverIP)) {
			_StopRouteRetry();
			_ReportConnected();
			return;
		}
	}

	if (++fRouteRetryAttempt >= kRouteRetryAttempts) {
		_StopRouteRetry();
		// Fail closed: tear the session down instead of leaving a tunnel
		// up that traffic may be bypassing. _Cleanup restores the routes.
		_SetState(VPN_STATE_ERROR, "could not route traffic into the tunnel");
		Disconnect();
	}
}


void
OpenVPNBackend::_ReportConnected()
{
	_SetState(VPN_STATE_CONNECTED,
		fDnsServers.empty() && fProfile.UsesVpnDns(fCarriesAll)
			? kNoVpnDnsDetail
			: fPendingDetail.Length() > 0 ? fPendingDetail.String() : NULL);
	fPendingDetail = "";
	fPendingServerIP = "";
	fCarrierRoutes.TakeRemoved();
	_StartRouteWatch();
}


void
OpenVPNBackend::_StartRouteWatch()
{
	_StopRouteWatch();
	BMessage tick(kMsgRouteWatch);
	fRouteWatchPause = 0;
	fRouteRepairFailures = 0;
	fRouteWatch = new BMessageRunner(BMessenger(this), &tick,
		kRouteWatchInterval);
	if (fRouteWatch == NULL || fRouteWatch->InitCheck() != B_OK) {
		fprintf(stderr, "[OpenVPN] could not start the route watchdog\n");
		_StopRouteWatch();
	}
}


void
OpenVPNBackend::_StopRouteWatch()
{
	delete fRouteWatch;
	fRouteWatch = NULL;
}


void
OpenVPNBackend::_HandleRouteWatch()
{
	if (fRouteWatch == NULL || fStopRequested || !fRoutesInstalled)
		return;
	if (fRouteWatchPause > 0) {
		fRouteWatchPause--;
		return;
	}

	if (fState != VPN_STATE_CONNECTED) {
		// openvpn is reconnecting by itself. Nothing may leave meanwhile but
		// its own packets; the next CONNECTED checks the rest.
		if (fResolvingSince > 0 && fPid > 0
				&& system_time() - fResolvingSince > kResolveTimeout) {
			// The name can't be looked up through the tunnel that is down, and
			// each try takes a minute. Only a new session helps. openvpn waits
			// for the answer and wouldn't react to SIGTERM.
			fprintf(stderr, "[OpenVPN] the server can't be looked up; starting "
				"again\n");
			fResolvingSince = 0;
			kill(fPid, SIGKILL);
			return;
		}
		if (fCarriesAll) {
			fCarrierRoutes.Remove(true, true);
			_ReportRemovedRoute();
		}
		if (!_ServerPinned()) {
			_PinServer(fInstalledServerIP);
			if (!_ServerPinned())
				fRouteWatchPause = kRouteWatchPause;
		}
		TunnelDns::Set(fDnsServers);
		return;
	}

	bool known = true;
	bool defaultOk = _RoutesLookRight(&known) || !known;
	if (defaultOk && _ServerPinned()) {
		fRouteRepairFailures = 0;
		TunnelDns::Set(fDnsServers);
		return;
	}

	fprintf(stderr, "[OpenVPN] route watchdog: tunnel routes changed "
		"under us; repairing\n");
	bool repaired = _EnsureRoutes(fInstalledServerIP);
	_ReportRemovedRoute();
	if (repaired) {
		if (_ServerPinned())
			printf("[OpenVPN] route watchdog: tunnel routes restored\n");
		else
			fRouteWatchPause = kRouteWatchPause;
		return;
	}
	if (++fRouteRepairFailures < kRouteRepairAttempts)
		return;

	// Could not repair it: stop claiming Connected and have openvpn restart
	// the session; its next CONNECTED goes through _EnsureRoutes again (and
	// fails closed with an error if the routes still can't be put back).
	_SetState(VPN_STATE_RECONNECTING, "tunnel route lost");
	_SendCommand("signal SIGUSR1");
}


void
OpenVPNBackend::_RemoveRoutes()
{
	if (!fRoutesInstalled)
		return;
	// Tear the default route down via the peer we ACTUALLY installed it
	// for, not via fTunPeer -- on a soft reconnect those two diverge,
	// and using fTunPeer here would call `route delete ... gw <new>`
	// which doesn't match the kernel's stored route and leaves the old
	// default in place.
	TunnelDns::Restore();
	_RemoveDnsRoutes();
	fDnsServers.clear();
	_ApplyRestore(fTunInterface, fInstalledTunPeer, fOrigGateway,
		fOrigGatewayIface, fInstalledServerIP);
	fCarrierRoutes.Restore();
	fRoutesInstalled = false;
	_RemoveSessionFile();
	fInstalledServerIP = "";
	fInstalledTunPeer = "";
}


void
OpenVPNBackend::_ApplyRestore(const BString& tunIface, const BString& tunPeer,
	const BString& origGateway, const BString& origGatewayIface,
	const BString& serverIP)
{
	// 1) Drop the default route we installed via the tunnel. (The ones of a
	// session that only carries some networks go away with the interface.) We do this
	// first so the kernel doesn't keep sending packets at a dead tun
	// peer while CarrierRoutes puts the original defaults back.
	if (tunIface.Length() > 0 && tunPeer.Length() > 0) {
		const char* const dropTunDefault[] = {
			"route", "delete", tunIface.String(), "inet", "0.0.0.0",
			"gw", tunPeer.String(), "netmask", "0.0.0.0", NULL
		};
		TunDevice::RunRoute(dropTunDefault);
	}

	// 2) Drop the server pin -- the dedicated /32 we added so openvpn's
	// own control traffic could escape the tunnel.
	if (serverIP.Length() > 0 && origGateway.Length() > 0
			&& origGatewayIface.Length() > 0) {
		const char* const dropPin[] = {
			"route", "delete", origGatewayIface.String(), "inet",
			serverIP.String(), "gw", origGateway.String(),
			"netmask", "255.255.255.255", NULL
		};
		TunDevice::RunRoute(dropPin);
	}
}


status_t
OpenVPNBackend::_SessionPath(BPath* path)
{
	if (path == NULL)
		return B_BAD_VALUE;
	status_t result = find_directory(B_USER_SETTINGS_DIRECTORY, path);
	if (result != B_OK)
		return result;
	result = path->Append("Sotoportego");
	if (result != B_OK)
		return result;
	result = create_directory(path->Path(), 0755);
	if (result != B_OK)
		return result;
	return path->Append("session");
}


bool
OpenVPNBackend::_WriteSessionFile() const
{
	BPath path;
	if (_SessionPath(&path) != B_OK)
		return false;

	BMessage record;
	record.AddInt32("openvpnPid", (int32)fPid);
	record.AddString("tunInterface", fTunInterface);
	record.AddString("tunPeer", fTunPeer);
	record.AddString("origGateway", fOrigGateway);
	record.AddString("origGatewayIface", fOrigGatewayIface);
	record.AddString("serverIP", fInstalledServerIP);
	// 0.3.1 and earlier kept one of the default routes here.
	record.AddBool("defaultsInCarrierRoutes", true);

	BFile file(path.Path(),
		B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
	if (file.InitCheck() != B_OK) {
		fprintf(stderr, "[OpenVPN] could not open session file %s: %s\n",
			path.Path(), strerror(file.InitCheck()));
		return false;
	}
	if (record.Flatten(&file) != B_OK) {
		fprintf(stderr, "[OpenVPN] could not flatten session record\n");
		return false;
	}
	return true;
}


void
OpenVPNBackend::_RemoveSessionFile() const
{
	BPath path;
	if (_SessionPath(&path) != B_OK)
		return;
	unlink(path.Path());
}


// The number may belong to any other program by now, for example after a
// restart of the computer.
static bool
is_openvpn(pid_t pid)
{
	team_info info;
	if (get_team_info(pid, &info) != B_OK)
		return false;
	BString args(info.args);
	int32 space = args.FindFirst(' ');
	if (space >= 0)
		args.Truncate(space);
	return args == "openvpn" || args.EndsWith("/openvpn");
}


void
OpenVPNBackend::RecoverIfCrashed()
{
	BPath path;
	if (_SessionPath(&path) != B_OK)
		return;

	BFile file(path.Path(), B_READ_ONLY);
	if (file.InitCheck() == B_ENTRY_NOT_FOUND)
		return;	// no previous session, nothing to do
	if (file.InitCheck() != B_OK) {
		fprintf(stderr, "[server] cannot open session file %s: %s\n",
			path.Path(), strerror(file.InitCheck()));
		return;
	}

	BMessage record;
	if (record.Unflatten(&file) != B_OK) {
		fprintf(stderr,
			"[server] session file %s is corrupt; removing\n", path.Path());
		unlink(path.Path());
		return;
	}

	int32 prevPid = -1;
	BString tunIface, tunPeer, origGateway, origGatewayIface, serverIP;
	record.FindInt32("openvpnPid", &prevPid);
	record.FindString("tunInterface", &tunIface);
	record.FindString("tunPeer", &tunPeer);
	record.FindString("origGateway", &origGateway);
	record.FindString("origGatewayIface", &origGatewayIface);
	record.FindString("serverIP", &serverIP);

	// If openvpn from the previous run is still alive (it can be -- only
	// the daemon supervisor died), terminate it before touching routes:
	// otherwise it would re-add the tunnel default after we restore the
	// underlying one.
	if (prevPid > 0 && is_openvpn((pid_t)prevPid)) {
		printf("[server] previous openvpn pid=%d still alive after a "
			"daemon crash; sending SIGTERM\n", (int)prevPid);
		kill((pid_t)prevPid, SIGTERM);
		for (int i = 0; i < 30; i++) {
			if (kill((pid_t)prevPid, 0) != 0)
				break;
			snooze(100000);
		}
		if (kill((pid_t)prevPid, 0) == 0) {
			kill((pid_t)prevPid, SIGKILL);
			waitpid((pid_t)prevPid, NULL, WNOHANG);
		}
	}

	printf("[server] recovering routes from previous crashed session "
		"(tun=%s peer=%s origGw=%s origIface=%s server=%s)\n",
		tunIface.String(), tunPeer.String(), origGateway.String(),
		origGatewayIface.String(), serverIP.String());
	_ApplyRestore(tunIface, tunPeer, origGateway, origGatewayIface, serverIP);
	// With it go the routes to the DNS servers of the VPN, whose addresses may
	// also exist in the local network.
	if (TunDevice::IsTunInterface(tunIface)) {
		const char* const argv[] = {
			"ifconfig", "--delete", tunIface.String(), NULL
		};
		TunDevice::RunIfconfig(argv, true);
	}
	if (!record.HasBool("defaultsInCarrierRoutes")
			&& origGateway.Length() > 0 && !RouteTable::HasDefault()) {
		TunDevice::DefaultRoute route;
		route.gateway = origGateway;
		route.iface = origGatewayIface;
		TunDevice::AddDefaultRoute(route);
	}

	unlink(path.Path());
}
