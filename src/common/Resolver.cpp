/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "Resolver.h"

#include <sys/types.h>
#include <netinet/in.h>
#include <resolv.h>


// Exported by libnetwork, but in no public header: they hand out the resolver
// states that gethostbyname() and getaddrinfo() use, last returned first.
extern "C" {
	res_state	__res_get_state(void);
	void		__res_put_state(res_state state);
}


// There is one state for each lookup that ever ran at the same time as others.
// The daemon never has more threads than this looking names up.
static const int kMaxStates = 8;


void
refresh_resolver()
{
	res_state states[kMaxStates];
	int count = 0;
	while (count < kMaxStates) {
		states[count] = __res_get_state();
		if (states[count] == NULL)
			break;
		res_ninit(states[count++]);
			// closes and frees what the state had
	}
	while (count > 0)
		__res_put_state(states[--count]);
}
