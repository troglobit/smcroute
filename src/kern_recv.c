/* Kernel API for join/leave multicast groups and add/del routes
 *
 * Copyright (C) 2011-2026  Joachim Wiberg <troglobit@gmail.com>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "config.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <net/if.h>
#include <netinet/in.h>
#ifdef IP_RECVIF
#include <net/if_dl.h>
#endif
#include <netinet/ip.h>
#include "kern.h"

/*
 * Read a packet from one of the mrouted sockets along with its ancillary
 * data.  The IPv4 header is part of the data, the IPv6 one is not.
 */
ssize_t kern_recv(int sd, void *buf, size_t len, struct kern_rx *rx)
{
	struct sockaddr_storage from;
	struct cmsghdr *cmsg;
	struct msghdr msgh;
	struct iovec iov;
	char cmbuf[256];
	ssize_t num;

	memset(rx, 0, sizeof(*rx));
	rx->hlim = -1;

	iov.iov_base = buf;
	iov.iov_len  = len;

	memset(&msgh, 0, sizeof(msgh));
	msgh.msg_name       = &from;
	msgh.msg_namelen    = sizeof(from);
	msgh.msg_iov        = &iov;
	msgh.msg_iovlen     = 1;
	msgh.msg_control    = cmbuf;
	msgh.msg_controllen = sizeof(cmbuf);

	num = recvmsg(sd, &msgh, 0);
	if (num < 0)
		return -1;

	/* The packet parsers require a complete datagram. */
	if (msgh.msg_flags & MSG_TRUNC) {
		errno = EMSGSIZE;
		return -1;
	}

	for (cmsg = CMSG_FIRSTHDR(&msgh); cmsg; cmsg = CMSG_NXTHDR(&msgh, cmsg)) {
#ifdef IP_PKTINFO
		if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO) {
			struct in_pktinfo ipi;

			memcpy(&ipi, CMSG_DATA(cmsg), sizeof(ipi));
			rx->ifindex = ipi.ipi_ifindex;
		}
#elif defined(IP_RECVIF)
		if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_RECVIF)
			rx->ifindex = ((struct sockaddr_dl *)CMSG_DATA(cmsg))->sdl_index;
#endif
#ifdef HAVE_IPV6_MULTICAST_HOST
		if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO) {
			struct in6_pktinfo ipi6;

			memcpy(&ipi6, CMSG_DATA(cmsg), sizeof(ipi6));
			rx->ifindex = ipi6.ipi6_ifindex;
		}
		if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_HOPLIMIT)
			memcpy(&rx->hlim, CMSG_DATA(cmsg), sizeof(rx->hlim));
#endif
	}

#ifdef HAVE_IPV6_MULTICAST_HOST
	if (msgh.msg_namelen >= sizeof(struct sockaddr_in6) && from.ss_family == AF_INET6)
		inet_addr6_set(&rx->src, &((struct sockaddr_in6 *)&from)->sin6_addr);
#endif

	return num;
}
