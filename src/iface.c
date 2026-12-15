/* Physical and virtual interface API
 *
 * Copyright (C) 2001-2005  Carsten Schill <carsten@cschill.de>
 * Copyright (C) 2006-2009  Julien BLACHE <jb@jblache.org>
 * Copyright (C) 2009       Todd Hayton <todd.hayton@gmail.com>
 * Copyright (C) 2009-2011  Micha Lenk <micha@debian.org>
 * Copyright (C) 2011-2026  Joachim Wiberg <troglobit@gmail.com>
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

#include "queue.h"

#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <limits.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#ifdef __linux__
#include <linux/if_vlan.h>
#include <linux/sockios.h>
#endif

#include "log.h"
#include "ipc.h"
#include "iface.h"
#include "mcgroup.h"
#include "timer.h"
#include "util.h"

static TAILQ_HEAD(iflist, iface) iface_list = TAILQ_HEAD_INITIALIZER(iface_list);

const char *qconf_name[QC_NUM] = {
	[QC_QUERY_INTERVAL]       = "query-interval",
	[QC_RESPONSE_INTERVAL]    = "response-interval",
	[QC_LAST_MEMBER_INTERVAL] = "last-member-interval",
	[QC_ROBUSTNESS]           = "robustness",
};
extern int do_vifs;

/*
 * Keep the first IPv4 and the first link-local IPv6 address of each
 * interface.  On Linux we can enumerate VIFs using ifindex, useful
 * for DHCP interfaces w/o any address yet.  Other UNIX systems will
 * fail on the MRT_ADD_VIF ioctl. if the kernel cannot find a matching
 * interface.
 */
static void set_addr(struct iface *iface, struct ifaddrs *ifa)
{
	if (!ifa->ifa_addr)
		return;

	if (ifa->ifa_addr->sa_family == AF_INET) {
		if (!iface->inaddr.s_addr)
			iface->inaddr = ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
	} else if (ifa->ifa_addr->sa_family == AF_INET6) {
		struct in6_addr *in6 = &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;

		if (IN6_IS_ADDR_LINKLOCAL(in6) && IN6_IS_ADDR_UNSPECIFIED(&iface->in6addr))
			iface->in6addr = *in6;
	}
}

/**
 * iface_update - Check of new interfaces
 */
void iface_update(void)
{
	struct ifaddrs *ifaddr, *ifa;
	struct iface *iface;

	if (getifaddrs(&ifaddr) == -1) {
		smclog(LOG_ERR, "Failed retrieving interface addresses: %s", strerror(errno));
		exit(EX_OSERR);
	}

	/* addresses may have gone away, start over */
	TAILQ_FOREACH(iface, &iface_list, link) {
		iface->inaddr.s_addr = 0;
		memset(&iface->in6addr, 0, sizeof(iface->in6addr));
	}

	for (ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
		int ifindex;

		ifindex = if_nametoindex(ifa->ifa_name);

		/* Check if already added? */
		iface = iface_find_by_name(ifa->ifa_name);
		if (iface) {
			smclog(LOG_DEBUG, "Found %s, updating ...", ifa->ifa_name);
			iface->flags = ifa->ifa_flags;

			if (ifindex != iface->ifindex || (iface->flags & IFF_MULTICAST) != IFF_MULTICAST) {
				mcgroup_prune(ifa->ifa_name);
				mroute_del_vif(ifa->ifa_name);
			}

			iface->ifindex = ifindex;
			set_addr(iface, ifa);
			continue;
		}

		smclog(LOG_DEBUG, "Found new interface %s, adding ...", ifa->ifa_name);
		iface = calloc(1, sizeof(struct iface));
		if (!iface) {
			smclog(LOG_ERR, "Failed allocating space for interface: %s", strerror(errno));
			exit(EX_OSERR);
		}

		set_addr(iface, ifa);
		iface->flags = ifa->ifa_flags;
		strlcpy(iface->ifname, ifa->ifa_name, sizeof(iface->ifname));
		iface->ifindex = if_nametoindex(iface->ifname);
		iface->vif = ALL_VIFS;
		iface->mif = ALL_MIFS;
		iface->mrdisc = 0;
		iface->threshold = DEFAULT_THRESHOLD;

		TAILQ_INSERT_TAIL(&iface_list, iface, link);
	}

	freeifaddrs(ifaddr);
}

/**
 * iface_init - Probe for interaces at startup
 *
 * Builds up a vector with active system interfaces.  Must be called
 * before any other interface functions in this module!
 */
void iface_init(void)
{
	iface_update();
}

/**
 * iface_exit - Tear down interface list and clean up
 */
void iface_exit(void)
{
	struct iface *iface, *tmp;

	TAILQ_FOREACH_SAFE(iface, &iface_list, link, tmp) {
		TAILQ_REMOVE(&iface_list, iface, link);
		free(iface);
	}
}

/**
 * iface_find - Find an interface by ifindex
 * @ifindex: Interface index
 *
 * Returns:
 * Pointer to a @struct iface of the matching interface, or %NULL if no
 * interface exists, or is up.  If more than one interface exists, chose
 * the interface that corresponds to a virtual interface.
 */
struct iface *iface_find(int ifindex)
{
	struct iface *iface;

	TAILQ_FOREACH(iface, &iface_list, link) {
		if (iface->ifindex == ifindex)
			return iface;
	}

	return NULL;
}

/* The ifindex of the interface a VLAN interface sits on, 0 if none */
int iface_lower(struct iface *iface)
{
#ifdef SIOCGIFVLAN
	struct vlan_ioctl_args arg = { .cmd = GET_VLAN_REALDEV_NAME_CMD };
	int sd, rc;

	strlcpy(arg.device1, iface->ifname, sizeof(arg.device1));
	sd = socket(AF_INET, SOCK_DGRAM, 0);
	if (sd == -1)
		return 0;

	rc = ioctl(sd, SIOCGIFVLAN, &arg);
	close(sd);
	if (rc)
		return 0;

	return if_nametoindex(arg.u.device2);
#else
	(void)iface;
	return 0;
#endif
}

/**
 * iface_find_by_name - Find an interface by name
 * @ifname: Interface name
 *
 * Returns:
 * Pointer to a @struct iface of the matching interface, or %NULL if no
 * interface exists, or is up.  If more than one interface exists, chose
 * the interface that corresponds to a virtual interface.
 */
struct iface *iface_find_by_name(const char *ifname)
{
	struct iface *candidate = NULL;
	struct iface *iface;
#ifdef __linux__
	char *ptr;
#endif
	char *nm;

	if (!ifname)
		return NULL;

	nm = strdup(ifname);
	if (!nm)
		return NULL;

#ifdef __linux__
	/* Linux alias interfaces should use the same VIF/MIF as parent */
	ptr = strchr(nm, ':');
	if (ptr)
		*ptr = 0;
#endif

	TAILQ_FOREACH(iface, &iface_list, link) {
		if (!strcmp(nm, iface->ifname)) {
			if (iface->vif != NO_VIF) {
				free(nm);
				return iface;
			}

			candidate = iface;
		}
	}

	free(nm);

	return candidate;
}

static struct iface *find_by_vif(vifi_t vif)
{
	struct iface *iface;

	TAILQ_FOREACH(iface, &iface_list, link) {
		if (iface->vif != NO_VIF && iface->vif == vif)
			return iface;
	}

	return NULL;
}

#ifdef HAVE_IPV6_MULTICAST_HOST
static struct iface *find_by_mif(mifi_t mif)
{
	struct iface *iface;

	TAILQ_FOREACH(iface, &iface_list, link) {
		if (iface->mif != NO_VIF && iface->mif == mif)
			return iface;
	}

	return NULL;
}
#endif

/**
 * iface_find_by_inbound - Find iface by route's inbound VIF
 * @route: Route's inbound to use
 *
 * Returns:
 * Pointer to a @struct iface of the requested interface, or %NULL if no
 * interface matching @mif exists.
 */
struct iface *iface_find_by_inbound(struct mroute *route)
{
#ifdef  HAVE_IPV6_MULTICAST_HOST
	if (route->group.ss_family == AF_INET6)
		return find_by_mif(route->inbound);
#endif

	return find_by_vif(route->inbound);
}

/**
 * iface_match_init - Initialize interface matching iterator
 * @state: Iterator state to be initialized
 */
void iface_match_init(struct ifmatch *state)
{
	state->iface = TAILQ_FIRST(&iface_list);
	state->match_count = 0;
}

/**
 * ifname_is_wildcard - Check whether interface name is a wildcard
 *
 * Returns:
 * %TRUE(1) if wildcard, %FALSE(0) if normal interface name
 */
int ifname_is_wildcard(const char *ifname)
{
	return (ifname && ifname[0] && ifname[strlen(ifname) - 1] == '+');
}

/* Does @ifname match @pattern, an interface name or wildcard? */
int ifname_match(const char *pattern, const char *ifname)
{
	size_t len = UINT_MAX;

	if (ifname_is_wildcard(pattern))
		len = strlen(pattern) - 1;

	return !strncmp(pattern, ifname, len);
}

/**
 * iface_match_by_name - Find matching interfaces by name pattern
 * @ifname: Interface name pattern
 * @reload: Set while reloading .conf
 * @state: Iterator state
 *
 * Interface name patterns use iptables- syntax, i.e. perform prefix
 * match with a trailing '+' matching anything.
 *
 * Returns:
 * Pointer to a @struct iface of the next matching interface, or %NULL if no
 * (more) interfaces exist (or are up).
 */
struct iface *iface_match_by_name(const char *ifname, int reload, struct ifmatch *state)
{
	if (!ifname)
		return NULL;

	while (state->iface != TAILQ_END(&iface_list)) {
		struct iface *iface = state->iface;

		if (ifname_match(ifname, iface->ifname)) {
			if (reload || !iface->unused) {
				state->iface = TAILQ_NEXT(iface, link);
				state->match_count++;

				return iface;
			}
		}

		state->iface = TAILQ_NEXT(iface, link);
	}

	return NULL;
}

/**
 * iface_iterator - Interface iterator
 * @first: Set to start from beginning
 *
 * Returns:
 * Pointer to a @struct iface, or %NULL when no more interfaces exist.
 */
struct iface *iface_iterator(int first)
{
	static struct iface *iface = NULL;

	if (first)
		iface = TAILQ_FIRST(&iface_list);
	else
		iface = TAILQ_NEXT(iface, link);

	return iface;
}

struct iface *iface_outbound_iterator(struct mroute *route, int first)
{
	struct iface *iface = NULL;
	static vifi_t i = 0;

	if (first)
		i = 0;

	while (i < MAX_MC_VIFS) {
		vifi_t vif = i++;

		if (route->ttl[vif] == 0)
			continue;

#ifdef HAVE_IPV6_MULTICAST_ROUTING
		if (route->group.ss_family == AF_INET6)
			iface = find_by_mif(vif);
		else
#endif
		iface = find_by_vif(vif);
		if (!iface)
			continue;

		return iface;
	}

	return NULL;
}

vifi_t iface_get_vif(int af_family, struct iface *iface)
{
#ifdef HAVE_IPV6_MULTICAST_HOST
	if (af_family == AF_INET6)
		return iface->mif;
#endif
	(void)af_family;
	return iface->vif;
}

/**
 * iface_match_vif_by_name - Get matching virtual interface index by interface name pattern (IPv4)
 * @ifname: Interface name pattern
 * @state: Iterator state
 *
 * Returns:
 * The virtual interface index if the interface matches and is registered
 * with the kernel, or -1 if no (more) matching virtual interfaces are found.
 */
vifi_t iface_match_vif_by_name(const char *ifname, struct ifmatch *state, struct iface **found)
{
	struct iface *iface;

	while ((iface = iface_match_by_name(ifname, 0, state))) {
		if (iface->vif != NO_VIF) {
			if (found)
				*found = iface;

//			smclog(LOG_DEBUG, "  %s has VIF %d", iface->ifname, iface->vif);
			return iface->vif;
		}

//		smclog(LOG_DEBUG, "  %s has NO VIF", iface->ifname);
		state->match_count--;
	}

	return NO_VIF;
}

/**
 * iface_match_mif_by_name - Get matching virtual interface index by interface name pattern (IPv6)
 * @ifname: Interface name pattern
 * @state: Iterator state
 *
 * Returns:
 * The virtual interface index if the interface matches and is registered
 * with the kernel, or -1 if no (more) matching virtual interfaces are found.
 */
mifi_t iface_match_mif_by_name(const char *ifname, struct ifmatch *state, struct iface **found)
{
	struct iface *iface;

	while ((iface = iface_match_by_name(ifname, 0, state))) {
		if (iface->mif != NO_VIF) {
			if (found)
				*found = iface;

			smclog(LOG_DEBUG, "  %s has MIF %d", iface->ifname, iface->mif);
			return iface->mif;
		}

		state->match_count--;
	}

	return NO_VIF;
}

/* The settings of one protocol on a phyint, null where the global one applies */
static int qconf_show(int sd, const char *proto, const struct qconf *qc, int mrdisc)
{
	char buf[64], ver[12] = "null";
	int mld = proto[0] == 'm';
	int i;

	if (qc->gen)
		snprintf(ver, sizeof(ver), "%d", qc->gen - mld);
	snprintf(buf, sizeof(buf), ",\"%s\":{\"enabled\":%s,\"mrdisc\":%s,\"version\":%s", proto,
		 qc->off ? "false" : "true", mrdisc ? "true" : "false", ver);
	if (ipc_send(sd, buf, strlen(buf)) < 0)
		return -1;

	for (i = 0; i < QC_NUM; i++) {
		if (qc->val[i])
			snprintf(buf, sizeof(buf), ",\"%s\":%d", qconf_name[i], qc->val[i]);
		else
			snprintf(buf, sizeof(buf), ",\"%s\":null", qconf_name[i]);
		if (ipc_send(sd, buf, strlen(buf)) < 0)
			return -1;
	}

	return ipc_send(sd, "}", 1);
}

/* Return all currently known interfaces */
int iface_show(int sd, enum show_mode mode)
{
	struct iface *iface;
	char *p = "PHYINT";
	char line[256];
	int inw;

	if (mode == SHOW_JSON) {
		int first = 1;
		const char *open = "{\"interfaces\":[";

		ipc_send(sd, open, strlen(open));
		iface = iface_iterator(1);
		while (iface) {
			char vif[12] = "null", mif[12] = "null";
			const char *role = "null";

			if (iface->vif < 65535)
				snprintf(vif, sizeof(vif), "%d", iface->vif);
			if (iface->mif < 65535)
				snprintf(mif, sizeof(mif), "%d", iface->mif);
			if (iface->proxy == PROXY_UPSTREAM)
				role = "\"upstream\"";
			else if (iface->proxy == PROXY_DOWNSTREAM)
				role = "\"downstream\"";

			snprintf(line, sizeof(line),
				 "%s{\"index\":%d,\"name\":\"%s\",\"vif\":%s,\"mif\":%s,"
				 "\"ttl-threshold\":%d,\"mrdisc\":%s,\"role\":%s,"
				 "\"proxy-querier\":%s",
				 first ? "" : ",", iface->ifindex, iface->ifname, vif, mif,
				 iface->threshold, iface->mrdisc ? "true" : "false", role,
				 iface->proxy_querier ? "true" : "false");
			if (ipc_send(sd, line, strlen(line)) < 0 ||
			    qconf_show(sd, "igmp", &iface->qconf[0], iface->mrdisc & MRDISC_IGMP) < 0 ||
			    qconf_show(sd, "mld", &iface->qconf[1], iface->mrdisc & MRDISC_MLD) < 0 ||
			    ipc_send(sd, "}", 1) < 0)
				return -1;
			first = 0;
			iface = iface_iterator(0);
		}
		ipc_send(sd, "]}\n", 3);
		return 0;
	}

	inw = iface_ifname_maxlen();
	if (inw < (int)strlen(p))
		inw = (int)strlen(p);

	snprintf(line, sizeof(line), " INDEX %-*s  VIF  MIF=\n", inw, p);
	ipc_send(sd, line, strlen(line));

	iface = iface_iterator(1);
	while (iface) {
		char buf[256];
		char vif[6];
		char mif[6];

		if (iface->vif < 65535)
			snprintf(vif, sizeof(vif), "%d", iface->vif);
		else
			snprintf(vif, sizeof(vif), "N/A");

		if (iface->mif < 65535)
			snprintf(mif, sizeof(mif), "%d", iface->mif);
		else
			snprintf(mif, sizeof(mif), "N/A");

		snprintf(buf, sizeof(buf), "%6d %-*s %4s %4s\n", iface->ifindex,
			 inw, iface->ifname, vif, mif);
		if (ipc_send(sd, buf, strlen(buf)) < 0) {
			smclog(LOG_ERR, "Failed sending reply to client: %s", strerror(errno));
			return -1;
		}

		iface = iface_iterator(0);
	}

	return 0;
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "linux"
 * End:
 */
