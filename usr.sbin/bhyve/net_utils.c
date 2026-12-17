/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2011 NetApp, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
 * EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/cdefs.h>
#include <sys/param.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <machine/vmm.h>
#include <net/ethernet.h>
#include <net/ieee_oui.h>

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bhyverun.h"
#include "config.h"
#include "debug.h"
#include "net_utils.h"

int
net_parsemac(const char *mac_str, uint8_t *mac_addr)
{
        struct ether_addr *ea;
        char zero_addr[ETHER_ADDR_LEN] = { 0, 0, 0, 0, 0, 0 };

	if (mac_str == NULL)
		return (EINVAL);

	ea = ether_aton(mac_str);

	if (ea == NULL || ETHER_IS_MULTICAST(ea->octet) ||
	    memcmp(ea->octet, zero_addr, ETHER_ADDR_LEN) == 0) {
		EPRINTLN("Invalid MAC %s", mac_str);
		return (EINVAL);
	} else
		memcpy(mac_addr, ea->octet, ETHER_ADDR_LEN);

        return (0);
}

int
net_parsemtu(const char *mtu_str, unsigned long *mtu)
{
	char *end;
	unsigned long val;

	assert(mtu_str != NULL);

	if (*mtu_str == '-')
		goto err;

	val = strtoul(mtu_str, &end, 0);

	if (*end != '\0')
		goto err;

	if (val == ULONG_MAX)
		return (ERANGE);

	if (val == 0 && errno == EINVAL)
		return (EINVAL);

	*mtu = val;

	return (0);

err:
	errno = EINVAL;
	return (EINVAL);
}

void
net_genmac(struct pci_devinst *pi, uint8_t *macaddr)
{
	/*
	 * Mirrors the approach of ether_gen_addr(9): hash the host UUID
	 * together with a per-device identifier, then map the digest into
	 * a FreeBSD-reserved OUI range -- here, the bhyve allocation
	 * (OUI_FREEBSD_BHYVE_LOW/_HIGH, see ieee_oui.h) rather than the
	 * generic one the kernel function draws from. If the host UUID
	 * hasn't been set up yet, fall back to a random, locally
	 * administered address, same as ether_gen_addr(9) does.
	 */
	SHA1_CTX ctx;
	unsigned char digest[SHA_DIGEST_LENGTH];
	char hostuuid[64];
	/*
	 * Large enough for "<hostuuid>-<slot>-<func>-<name>\0": hostuuid is
	 * capped at sizeof(hostuuid) bytes; pi_slot/pi_func are uint8_t (up
	 * to 3 digits each); the VM name returned by get_config_value("name")
	 * is capped at VM_MAX_NAMELEN bytes (machine/vmm.h).
	 */
	char nstr[sizeof(hostuuid) + 3 + 3 + VM_MAX_NAMELEN + 4];
	size_t len;
	uint32_t nic;

	len = sizeof(hostuuid);
	if (sysctlbyname("kern.hostuuid", hostuuid, &len, NULL, 0) != 0 ||
	    strcmp(hostuuid, "00000000-0000-0000-0000-000000000000") == 0) {
		arc4random_buf(macaddr, ETHER_ADDR_LEN);
		macaddr[0] &= 0xfe;	/* Unicast. */
		macaddr[0] |= 0x02;	/* Locally administered. */
		return;
	}

	snprintf(nstr, sizeof(nstr), "%s-%d-%d-%s", hostuuid, pi->pi_slot,
	    pi->pi_func, get_config_value("name"));

	SHA1_Init(&ctx);
	SHA1_Update(&ctx, nstr, strlen(nstr));
	SHA1_Final(digest, &ctx);

	nic = ((uint32_t)digest[0] << 16 | (uint32_t)digest[1] << 8 |
	    digest[2]) & 0xfffff;
	if (nic == 0)
		nic = 1;

	macaddr[0] = (OUI_FREEBSD_BASE >> 40) & 0xff;
	macaddr[1] = (OUI_FREEBSD_BASE >> 32) & 0xff;
	macaddr[2] = (OUI_FREEBSD_BASE >> 24) & 0xff;
	macaddr[3] = (nic >> 16) & 0xff;
	macaddr[4] = (nic >> 8) & 0xff;
	macaddr[5] = nic & 0xff;
}
