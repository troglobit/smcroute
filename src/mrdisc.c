/* Multicast Router Discovery, RFC 4286
 *
 * Copyright (C) 2017-2026  Joachim Wiberg <troglobit@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301 USA
 */

#include "config.h"
#include "queue.h"

#include <errno.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <sys/socket.h>

#include "iface.h"
#include "inet.h"
#include "kern.h"
#include "log.h"
#include "mcgroup.h"
#include "mrdisc.h"
#include "socket.h"
#include "timer.h"

/* All messages are sent 8 bytes long, Linux drops shorter IGMP and ICMPv6 */
#define MRD_LEN		8

struct mrd {
	LIST_ENTRY(mrd) link;

	int    ifindex;
	int    family;
	int    sd;			/* holds the All-Routers membership */
	time_t replied;			/* last solicited advertisement */
};

static uint8_t interval = MRDISC_INTERVAL_DEFAULT;
static LIST_HEAD(, mrd) mrd_list = LIST_HEAD_INITIALIZER();

static struct mrd *find(int ifindex, int family)
{
	struct mrd *entry;

	LIST_FOREACH(entry, &mrd_list, link) {
		if (entry->ifindex == ifindex && entry->family == family)
			return entry;
	}

	return NULL;
}

/* Send to All-Snoopers from the address of @iface, link-local for IPv6 */
static int mrd_send(struct iface *iface, int family, int msg)
{
	uint8_t buf[MRD_LEN] = { 0 };
	inet_addr_t src = { 0 }, dst = { 0 };

	if (msg == ADVERT)
		buf[1] = interval;

#ifdef HAVE_IPV6_MULTICAST_HOST
	if (family == AF_INET6) {
		if (IN6_IS_ADDR_UNSPECIFIED(&iface->in6addr))
			return errno = EADDRNOTAVAIL;

		/* the kernel fills in the ICMPv6 checksum */
		buf[0] = MRD_ICMP6 + msg;
		inet_addr6_set(&src, &iface->in6addr);
		inet_str2addr("ff02::6a", &dst);
	} else
#else
	(void)family;
#endif
	{
		uint16_t csum;

		if (!iface->inaddr.s_addr)
			return errno = EADDRNOTAVAIL;

		buf[0] = MRD_IGMP + msg;
		csum = inet_cksum(buf, sizeof(buf));
		memcpy(&buf[2], &csum, sizeof(csum));
		inet_addr_set(&src, &iface->inaddr);
		inet_str2addr("224.0.0.106", &dst);
	}

	return kern_send(iface, &src, &dst, buf, sizeof(buf));
}

static void announce(struct mrd *entry)
{
	struct iface *iface = iface_find(entry->ifindex);

	if (!iface)
		return;

	smclog(LOG_DEBUG, "Sending mrdisc announcement on %s", iface->ifname);
	if (mrd_send(iface, entry->family, ADVERT)) {
		/* no address yet, or link down */
		if (errno == EADDRNOTAVAIL || errno == ENETUNREACH || errno == ENETDOWN)
			return;

		smclog(LOG_WARNING, "Failed sending mrdisc announcement on %s: %s",
		       iface->ifname, strerror(errno));
	}
}

static void announce_all(void *arg)
{
	struct mrd *entry;

	(void)arg;
	LIST_FOREACH(entry, &mrd_list, link)
		announce(entry);
}

/* Solicitations are sent to All-Routers, join to receive them */
static int join(struct iface *iface, int family, int sd, int cmd)
{
	struct mcgroup mcg = { .iface = iface };

	inet_str2addr(family == AF_INET6 ? "ff02::2" : "224.0.0.2", &mcg.group);
	inet_anyaddr(family, &mcg.source);

	return kern_join_leave(sd, cmd, &mcg);
}

int mrdisc_init(int period)
{
	interval = period;
	if (timer_add(interval, announce_all, NULL) < 0 && errno != EEXIST) {
		smclog(LOG_ERR, "Failed starting mrdisc announcement timer.");
		return -1;
	}

	return 0;
}

/*
 * Start announcing @family on @iface, unless already.
 */
int mrdisc_register(struct iface *iface, int family)
{
	struct mrd *entry;

	if (find(iface->ifindex, family))
		return 0;

	entry = calloc(1, sizeof(*entry));
	if (!entry) {
		smclog(LOG_ERR, "Out of memory in %s()", __func__);
		return -1;
	}

	entry->ifindex = iface->ifindex;
	entry->family  = family;
	entry->sd      = socket_create(family, SOCK_DGRAM, 0, NULL, NULL);
	if (entry->sd < 0 || join(iface, family, entry->sd, 1))
		smclog(LOG_WARNING, "No mrdisc solicitations on %s, announcing only", iface->ifname);

	LIST_INSERT_HEAD(&mrd_list, entry, link);
	announce(entry);

	return 0;
}

/*
 * Stop announcing @family on @iface, with a termination message.
 */
int mrdisc_deregister(struct iface *iface, int family)
{
	struct mrd *entry;

	entry = find(iface->ifindex, family);
	if (!entry)
		return 0;

	mrd_send(iface, family, TERM);
	if (entry->sd >= 0) {
		join(iface, family, entry->sd, 0);
		socket_close(entry->sd);
	}

	LIST_REMOVE(entry, link);
	free(entry);

	return 0;
}

/* Terminate on all interfaces, before the mrouted sockets close */
void mrdisc_exit(void)
{
	struct mrd *entry, *tmp;

	LIST_FOREACH_SAFE(entry, &mrd_list, link, tmp) {
		struct iface *iface = iface_find(entry->ifindex);

		if (iface)
			mrdisc_deregister(iface, entry->family);
	}
}

/* Answer a solicitation, at most once a second */
static void solicited(int ifindex, int family)
{
	struct mrd *entry = find(ifindex, family);
	struct timespec now;

	if (!entry)
		return;

	clock_gettime(CLOCK_MONOTONIC, &now);
	if (entry->replied == now.tv_sec)
		return;
	entry->replied = now.tv_sec;

	smclog(LOG_DEBUG, "Received mrdisc solicitation");
	announce(entry);
}

/* An IGMP packet from the mrouted socket, IP header included */
void mrdisc_recv(int ifindex, const uint8_t *buf, size_t len)
{
	const struct ip *ip = (const struct ip *)buf;
	size_t hlen;

	if (len < sizeof(*ip))
		return;

	hlen = ip->ip_hl << 2;
	if (hlen < sizeof(*ip) || len < hlen + 4)
		return;

	if (buf[hlen] != MRD_IGMP + SOLICIT || inet_cksum(buf + hlen, len - hlen))
		return;

	solicited(ifindex, AF_INET);
}

/* An ICMPv6 message from the mrouted socket, checksum verified by the kernel */
void mrdisc_recv6(int ifindex, const uint8_t *buf, size_t len)
{
	if (len < 4 || buf[0] != MRD_ICMP6 + SOLICIT)
		return;

	solicited(ifindex, AF_INET6);
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "linux"
 * End:
 */
