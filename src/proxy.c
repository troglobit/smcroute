/* IGMP/MLD proxying, RFC 4605
 *
 * Copyright (C) 2026  Joachim Wiberg <troglobit@gmail.com>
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
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "iface.h"
#include "igmp.h"
#include "ipc.h"
#include "kern.h"
#include "log.h"
#include "mcgroup.h"
#include "mld.h"
#include "mroute.h"
#include "proxy.h"
#include "script.h"
#include "timer.h"
#include "util.h"

/* smcroute.conf querier settings, timers in seconds, RFC 3376 §8 */
enum { ROUTER_TIMEOUT = QC_NUM, TOPOLOGY_QUERY, ROUTER_ALERT, PROXY_LIMIT };

static struct {
	const char *keyword;
	int val, def, min, max;
} settings[] = {
	[QC_QUERY_INTERVAL]       = { "global-query-interval",       125, 125, 1, 1024 },
	[QC_RESPONSE_INTERVAL]    = { "global-response-interval",     10,  10, 1, 1024 },
	[QC_LAST_MEMBER_INTERVAL] = { "global-last-member-interval",   1,   1, 1, 1024 },
	[QC_ROBUSTNESS]           = { "robustness",                    2,   2, 2,   10 },
	[ROUTER_TIMEOUT]          = { "router-timeout",                0,   0, 1, 1024 }, /* 0: derived */
	[TOPOLOGY_QUERY]          = { "topology-query",                1,   1, 0,    1 },
	[ROUTER_ALERT]            = { "router-alert",                  1,   1, 0,    1 },
	[PROXY_LIMIT]             = { "proxy-limit",                4096, 4096, 0, 1000000 }, /* 0: none */
};

/* Joined on downstream interfaces to receive what hosts send to routers */
static const char *control_groups[] = {
	"224.0.0.22", "224.0.0.2",	/* IGMPv3 reports, leaves and MRD */
	"ff02::16",   "ff02::2",	/* MLDv2 reports, done and MRD */
};

/* An older protocol version in use, and for how long to assume so */
struct gen {
	int    cur;
	time_t expires;
};

struct source {
	TAILQ_ENTRY(source) link;
	inet_addr_t addr;
	time_t      created;
	time_t      expires;
};

/*
 * Membership of one group on one downstream interface, RFC 5790
 * lightweight semantics: EXCLUDE{} means any source, INCLUDE lists
 * the wanted sources, each with its own timer.
 */
struct member {
	TAILQ_ENTRY(member) link;
	inet_addr_t  group;
	int          exclude;
	time_t       created;
	time_t       expires;		/* group timer, EXCLUDE mode */
	inet_addr_t  reporter;		/* last host to report membership */
	struct gen   gen;		/* lowest host version present */
	int          leaving;		/* last member intervals left */
	struct proxy_iface *pif;
	TAILQ_HEAD(, source) sources;
};

/* Querier state, one per address family on an interface */
struct querier {
	struct gen  gen;		/* query version in use on the link */
	int         me;			/* we send the queries */
	inet_addr_t other;		/* elected querier when not us */
	time_t      expires;		/* other querier present timeout */
	int         startup;		/* startup queries left to send */
	time_t      next;		/* next general query */
};

/* A subscription on the upstream, on behalf of the downstreams */
struct upjoin {
	TAILQ_ENTRY(upjoin) link;
	struct iface *iface;
	inet_addr_t   group;
	int           sd;
	int           exclude;		/* any source, else the sources below */
	int           num;
	inet_addr_t  *srcs;
	int           keep;		/* still wanted, during a sync */
};

struct proxy_iface {
	TAILQ_ENTRY(proxy_iface) link;
	struct iface *iface;
	int           role;
	int           sd[NELEMS(control_groups)];	/* -1 if not joined */
	struct querier querier[2];			/* IPv4, IPv6 */
	int           parent;				/* ifindex below a VLAN interface */
	int           off[2];				/* families disabled when added */
	TAILQ_HEAD(, member) members;
};

/* mfilter rule, the longest matching prefix decides */
struct filter {
	TAILQ_ENTRY(filter) link;
	char         ifname[IFNAMSIZ];	/* downstream, wildcard, or "" for all */
	inet_addr_t  group;
	int          len;
	int          deny;
};

static TAILQ_HEAD(, proxy_iface) pif_list = TAILQ_HEAD_INITIALIZER(pif_list);
static TAILQ_HEAD(, filter) filter_list = TAILQ_HEAD_INITIALIZER(filter_list);
static TAILQ_HEAD(, upjoin) upjoin_list = TAILQ_HEAD_INITIALIZER(upjoin_list);
static struct proxy_iface *upstream;


void proxy_conf_reset(void)
{
	struct filter *f, *tmp;
	size_t i;

	for (i = 0; i < NELEMS(settings); i++)
		settings[i].val = settings[i].def;
	kern_router_alert(settings[ROUTER_ALERT].val);

	TAILQ_FOREACH_SAFE(f, &filter_list, link, tmp) {
		TAILQ_REMOVE(&filter_list, f, link);
		free(f);
	}
}

/* Allow or deny memberships for @group/@len on downstream @ifname, NULL for all */
int proxy_filter(const char *ifname, inet_addr_t *group, int len, int deny)
{
	struct filter *f;

	f = calloc(1, sizeof(*f));
	if (!f) {
		smclog(LOG_ERR, "Out of memory in %s()", __func__);
		return -1;
	}

	if (ifname)
		strlcpy(f->ifname, ifname, sizeof(f->ifname));
	if (inet_netaddr(group, len, &f->group)) {
		free(f);
		return -1;
	}
	f->len   = len;
	f->deny  = deny;
	TAILQ_INSERT_TAIL(&filter_list, f, link);

	return 0;
}

/* A rule naming the interface beats one of the same length for all */
static int allowed(struct iface *iface, inet_addr_t *group)
{
	struct filter *f, *best = NULL;

	TAILQ_FOREACH(f, &filter_list, link) {
		inet_addr_t net;

		if (f->group.ss_family != group->ss_family)
			continue;
		if (f->ifname[0] && !ifname_match(f->ifname, iface->ifname))
			continue;

		if (inet_netaddr(group, f->len, &net) || inet_addr_cmp(&net, &f->group))
			continue;

		if (best && f->len < best->len)
			continue;
		if (best && f->len == best->len && !(f->ifname[0] && !best->ifname[0]))
			continue;

		best = f;
	}

	return !best || !best->deny;
}

/* The value of @arg for setting @i, -1 when missing or out of range */
static int setting_val(int i, const char *arg)
{
	int val;

	if (!arg)
		return -1;

	if (settings[i].max == 1 && !strcmp(arg, "on"))
		val = 1;
	else if (settings[i].max == 1 && !strcmp(arg, "off"))
		val = 0;
	else
		val = atoi(arg);
	if (val < settings[i].min || val > settings[i].max)
		return -1;

	return val;
}

/* Returns 0 if @keyword is not a setting, 1 when set, -1 when @arg is out of range */
int proxy_conf(const char *keyword, const char *arg)
{
	size_t i;
	int val;

	for (i = 0; i < NELEMS(settings); i++) {
		if (strcmp(settings[i].keyword, keyword))
			continue;

		val = setting_val(i, arg);
		if (val < 0)
			return -1;

		settings[i].val = val;
		if (i == ROUTER_ALERT)
			kern_router_alert(val);
		return 1;
	}

	return 0;
}

/*
 * Querier setting of a phyint, both families unless @keyword starts
 * with igmp- or mld-.  Without @opt, only tells if @keyword is one.
 * Returns as proxy_conf().
 */
int proxy_conf_phyint(struct phyint *opt, const char *keyword, const char *arg)
{
	int family = 0, val, i;

	if (!strncmp(keyword, "igmp-", 5)) {
		family   = AF_INET;
		keyword += 5;
	} else if (!strncmp(keyword, "mld-", 4)) {
		family   = AF_INET6;
		keyword += 4;
	}

	for (i = 0; i < QC_NUM; i++) {
		if (strcmp(qconf_name[i], keyword))
			continue;
		if (!opt)
			return 1;

		val = setting_val(i, arg);
		if (val < 0)
			return -1;

		if (family != AF_INET6)
			opt->qconf[0].val[i] = val;
		if (family != AF_INET)
			opt->qconf[1].val[i] = val;
		return 1;
	}

	return 0;
}

static struct qconf *qconf_of(struct proxy_iface *pif, int family)
{
	return &pif->iface->qconf[family == AF_INET6];
}

static int qval(struct proxy_iface *pif, int family, int id)
{
	int val = qconf_of(pif, family)->val[id];

	return val ? val : settings[id].val;
}

static int query_interval(struct proxy_iface *pif, int family)
{
	return qval(pif, family, QC_QUERY_INTERVAL);
}

static int robustness(struct proxy_iface *pif, int family)
{
	return qval(pif, family, QC_ROBUSTNESS);
}

/* Must not exceed the query interval, RFC 3376 §8.3 */
static int response_interval(struct proxy_iface *pif, int family)
{
	return MIN(qval(pif, family, QC_RESPONSE_INTERVAL), query_interval(pif, family));
}

/* Group membership interval, RFC 3376 §8.4 */
static int group_interval(struct proxy_iface *pif, int family)
{
	return robustness(pif, family) * query_interval(pif, family) + response_interval(pif, family);
}

/* Other querier present interval, RFC 3376 §8.5 */
static int other_querier_interval(struct proxy_iface *pif, int family)
{
	if (settings[ROUTER_TIMEOUT].val)
		return settings[ROUTER_TIMEOUT].val;

	return robustness(pif, family) * query_interval(pif, family) + response_interval(pif, family) / 2;
}

/* Startup query interval, RFC 3376 §8.6 */
static int startup_interval(struct proxy_iface *pif, int family)
{
	return MAX(query_interval(pif, family) / 4, 1);
}

/* Last member query time, RFC 3376 §8.8 and §8.9 */
static int last_member_time(struct proxy_iface *pif, int family)
{
	return robustness(pif, family) * qval(pif, family, QC_LAST_MEMBER_INTERVAL);
}

/* Highest protocol generation to use, IGMPv3 and MLDv2 unless configured */
static int max_gen(struct proxy_iface *pif, int family)
{
	int gen = qconf_of(pif, family)->gen;

	return gen ? gen : 3;
}

/* Is @family proxied on @pif? */
static int active(struct proxy_iface *pif, int family)
{
	return !pif->off[family == AF_INET6] && iface_get_vif(family, pif->iface) != NO_VIF;
}

static time_t now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

static const char *family_name(int family)
{
	return family == AF_INET6 ? "MLD" : "IGMP";
}

static struct querier *querier_of(struct proxy_iface *pif, int family)
{
	return &pif->querier[family == AF_INET6];
}

/* Address family of index @i in the per-family arrays */
static int family_of(size_t i)
{
	return i ? AF_INET6 : AF_INET;
}

/* Lower a timer, never extend it.  Returns 1 when lowered. */
static int lower(time_t *expires, time_t to)
{
	if (*expires <= to)
		return 0;

	*expires = to;

	return 1;
}

/* Older version seen, RFC 3376 §7.2.1 and §7.3.2 */
static void gen_seen(struct gen *g, int gen, time_t expires)
{
	if (gen == 3 || gen > g->cur)
		return;

	g->cur     = gen;
	g->expires = expires;
}

static void gen_tick(struct gen *g, int max, time_t t)
{
	if (g->cur > max || (g->cur < max && g->expires <= t))
		g->cur = max;
}

/* Our address of @family on @iface, 0 if none */
static int local_addr(struct iface *iface, int family, inet_addr_t *addr)
{
	memset(addr, 0, sizeof(*addr));
#ifdef HAVE_IPV6_MULTICAST_HOST
	if (family == AF_INET6) {
		if (IN6_IS_ADDR_UNSPECIFIED(&iface->in6addr))
			return 0;

		inet_addr6_set(addr, &iface->in6addr);
		return 1;
	}
#endif
	(void)family;
	if (!iface->inaddr.s_addr)
		return 0;

	inet_addr_set(addr, &iface->inaddr);
	return 1;
}

/*
 * The address we query from: our own, or the unspecified one when we
 * have none or are told to send proxy queries, RFC 4541 §2.1.1.1.
 * Returns 1 for our own, 0 for a proxy query, -1 when neither works.
 */
static int querier_addr(struct proxy_iface *pif, int family, inet_addr_t *addr)
{
	if (!pif->iface->proxy_querier && local_addr(pif->iface, family, addr))
		return 1;

	inet_anyaddr(family, addr);

	return kern_proxy_queries() ? 0 : -1;
}

static const char *role_str(int role)
{
	return role == PROXY_UPSTREAM ? "upstream" : "downstream";
}

static struct proxy_iface *pif_find(struct iface *iface)
{
	struct proxy_iface *pif;

	TAILQ_FOREACH(pif, &pif_list, link) {
		if (pif->iface == iface)
			return pif;
	}

	return NULL;
}

int proxy_role(struct iface *iface)
{
	struct proxy_iface *pif;

	pif = pif_find(iface);
	return pif ? pif->role : PROXY_NONE;
}

static int num_members;
static int limit_logged;

static struct member *member_find(struct proxy_iface *pif, inet_addr_t *group)
{
	struct member *m;

	TAILQ_FOREACH(m, &pif->members, link) {
		if (!inet_addr_cmp(&m->group, group))
			return m;
	}

	return NULL;
}

/* Find or create the membership, flagging a change that affects forwarding */
static struct member *member_get(struct proxy_iface *pif, inet_addr_t *src, inet_addr_t *group,
				 int exclude, int *changed)
{
	struct member *m;

	m = member_find(pif, group);
	if (m) {
		m->reporter = *src;
		if (exclude && !m->exclude) {
			m->exclude = 1;
			*changed = 1;
		}

		return m;
	}

	if (settings[PROXY_LIMIT].val && num_members >= settings[PROXY_LIMIT].val) {
		if (!limit_logged)
			smclog(LOG_WARNING, "Reached proxy-limit %d, ignoring new memberships",
			       settings[PROXY_LIMIT].val);
		limit_logged = 1;
		return NULL;
	}

	m = calloc(1, sizeof(*m));
	if (!m) {
		smclog(LOG_ERR, "Out of memory in %s()", __func__);
		return NULL;
	}

	num_members++;
	m->pif      = pif;
	m->group    = *group;
	m->reporter = *src;
	m->exclude  = exclude;
	m->created  = now();
	m->gen.cur = 3;
	TAILQ_INIT(&m->sources);
	TAILQ_INSERT_TAIL(&pif->members, m, link);
	*changed = 1;
	script_member("join", pif->iface->ifname, group);

	return m;
}

static void last_member(void *arg);

static void leaving_stop(struct member *m)
{
	if (!m->leaving)
		return;

	m->leaving = 0;
	timer_del(last_member, m);
}

static void member_del(struct proxy_iface *pif, struct member *m)
{
	struct source *s, *tmp;

	leaving_stop(m);
	TAILQ_FOREACH_SAFE(s, &m->sources, link, tmp) {
		TAILQ_REMOVE(&m->sources, s, link);
		free(s);
	}
	TAILQ_REMOVE(&pif->members, m, link);
	free(m);
	num_members--;
	limit_logged = 0;
}

static struct source *source_find(struct member *m, inet_addr_t *addr)
{
	struct source *s;

	TAILQ_FOREACH(s, &m->sources, link) {
		if (!inet_addr_cmp(&s->addr, addr))
			return s;
	}

	return NULL;
}

/* Returns 1 if the source is new to the member */
static int source_refresh(struct member *m, inet_addr_t *addr, time_t expires)
{
	struct source *s;
	int new = 0;

	s = source_find(m, addr);
	if (!s) {
		s = calloc(1, sizeof(*s));
		if (!s) {
			smclog(LOG_ERR, "Out of memory in %s()", __func__);
			return 0;
		}

		s->addr    = *addr;
		s->created = now();
		TAILQ_INSERT_TAIL(&m->sources, s, link);
		new = 1;
	}
	s->expires = expires;

	return new;
}

/* Does downstream @pif want the (S,G) of kernel entry @kern? */
static int wants(struct proxy_iface *pif, struct mroute *kern)
{
	struct member *m;

	m = member_find(pif, &kern->group);
	if (!m)
		return 0;
	if (m->exclude)
		return 1;

	return source_find(m, &kern->source) != NULL;
}

static struct upjoin *upjoin_find(inet_addr_t *group)
{
	struct upjoin *uj;

	TAILQ_FOREACH(uj, &upjoin_list, link) {
		if (!inet_addr_cmp(&uj->group, group))
			return uj;
	}

	return NULL;
}

static void upjoin_del(struct upjoin *uj)
{
	char g[INET_ADDRSTR_LEN];

	smclog(LOG_INFO, "Leaving %s on upstream %s", inet_addr2str(&uj->group, g, sizeof(g)),
	       uj->iface->ifname);

	mcgroup_leave(uj->iface, NULL, &uj->group, uj->sd);
	TAILQ_REMOVE(&upjoin_list, uj, link);
	free(uj->srcs);
	free(uj);
}

/* Any downstream with an EXCLUDE membership for @group? */
static int any_exclude(inet_addr_t *group)
{
	struct proxy_iface *pif;
	struct member *m;

	TAILQ_FOREACH(pif, &pif_list, link) {
		m = member_find(pif, group);
		if (m && m->exclude)
			return 1;
	}

	return 0;
}

/* The sources wanted for @group on any downstream, without duplicates */
static int upjoin_sources(inet_addr_t *group, inet_addr_t **srcs)
{
	struct proxy_iface *pif;
	struct member *m;
	struct source *s;
	int i, num = 0, max = 0;

	*srcs = NULL;
	TAILQ_FOREACH(pif, &pif_list, link) {
		m = member_find(pif, group);
		if (!m)
			continue;

		TAILQ_FOREACH(s, &m->sources, link)
			max++;
	}
	if (!max)
		return 0;

	*srcs = calloc(max, sizeof(**srcs));
	if (!*srcs) {
		smclog(LOG_ERR, "Out of memory in %s()", __func__);
		return 0;
	}

	TAILQ_FOREACH(pif, &pif_list, link) {
		m = member_find(pif, group);
		if (!m)
			continue;

		TAILQ_FOREACH(s, &m->sources, link) {
			for (i = 0; i < num; i++) {
				if (!inet_addr_cmp(&(*srcs)[i], &s->addr))
					break;
			}
			if (i == num)
				(*srcs)[num++] = s->addr;
		}
	}

	return num;
}

/*
 * Subscribe the upstream to @group: any source when a downstream has an
 * EXCLUDE member, else the union of their sources, RFC 3376 §3.2.
 */
static void upjoin_sync(inet_addr_t *group)
{
	char g[INET_ADDRSTR_LEN];
	inet_addr_t *srcs = NULL;
	struct upjoin *uj;
	int exclude, num = 0;

	if (!active(upstream, group->ss_family))
		return;

	exclude = any_exclude(group);
	if (!exclude)
		num = upjoin_sources(group, &srcs);
	if (!exclude && !num)
		return;

	inet_addr2str(group, g, sizeof(g));
	uj = upjoin_find(group);
	if (!uj) {
		int sd;

		sd = mcgroup_join(upstream->iface, NULL, group);
		if (sd == -1) {
			smclog(LOG_WARNING, "Failed joining %s on upstream %s", g, upstream->iface->ifname);
			free(srcs);
			return;
		}

		uj = calloc(1, sizeof(*uj));
		if (!uj) {
			smclog(LOG_ERR, "Out of memory in %s()", __func__);
			mcgroup_leave(upstream->iface, NULL, group, sd);
			free(srcs);
			return;
		}

		uj->iface   = upstream->iface;
		uj->group   = *group;
		uj->sd      = sd;
		uj->exclude = 1;
		TAILQ_INSERT_TAIL(&upjoin_list, uj, link);

		smclog(LOG_INFO, "Joined %s on upstream %s", g, uj->iface->ifname);
	}
	uj->keep = 1;

	if (exclude == uj->exclude && num == uj->num &&
	    (!num || !memcmp(srcs, uj->srcs, num * sizeof(*srcs)))) {
		free(srcs);
		return;
	}

	if (kern_set_filter(uj->sd, uj->iface, group, exclude, srcs, num)) {
		smclog(LOG_WARNING, "Failed setting %d source filter for %s on upstream %s: %s", num, g,
		       uj->iface->ifname, errno == ENOBUFS ? "too many sources, see igmp_max_msf" : strerror(errno));
		free(srcs);
		return;
	}

	free(uj->srcs);
	uj->srcs    = srcs;
	uj->num     = num;
	uj->exclude = exclude;

	if (exclude)
		smclog(LOG_INFO, "Subscribed to %s on upstream %s, any source", g, uj->iface->ifname);
	else
		smclog(LOG_INFO, "Subscribed to %s on upstream %s, %d sources", g, uj->iface->ifname, num);
}

/*
 * Host side, RFC 4605 §4.1: the upstream subscribes to the union of
 * the downstream memberships of @group, or of all groups when NULL.
 */
static void upstream_sync(inet_addr_t *group)
{
	struct proxy_iface *pif;
	struct upjoin *uj, *tmp;
	struct member *m;

	TAILQ_FOREACH(uj, &upjoin_list, link) {
		if (!group || !inet_addr_cmp(&uj->group, group))
			uj->keep = 0;
	}

	if (upstream && group)
		upjoin_sync(group);

	TAILQ_FOREACH(pif, &pif_list, link) {
		if (!upstream || group)
			break;
		if (pif->role != PROXY_DOWNSTREAM)
			continue;

		TAILQ_FOREACH(m, &pif->members, link)
			upjoin_sync(&m->group);
	}

	TAILQ_FOREACH_SAFE(uj, &upjoin_list, link, tmp) {
		if (!uj->keep)
			upjoin_del(uj);
	}
}

/* The memberships of @group changed, NULL for all */
static void membership_changed(inet_addr_t *group)
{
	upstream_sync(group);
	mroute_update_group(group);
}

/*
 * Forwarding rules, RFC 4605 §4.2: traffic from the upstream goes to
 * every downstream with a member for it, traffic from a downstream
 * goes to the upstream and to every other downstream with a member.
 * Returns the number of oifs set.
 */
int proxy_oifs(struct mroute *kern)
{
	struct proxy_iface *in, *pif;
	int num = 0;

	in = pif_find(iface_find_by_inbound(kern));
	if (!in)
		return 0;
	if (!active(in, kern->group.ss_family))
		return 0;
	if (in->role == PROXY_DOWNSTREAM && !allowed(in->iface, &kern->group))
		return 0;

	TAILQ_FOREACH(pif, &pif_list, link) {
		vifi_t vif;

		if (pif == in || !active(pif, kern->group.ss_family))
			continue;

		vif = iface_get_vif(kern->group.ss_family, pif->iface);

		if (pif->role == PROXY_UPSTREAM || wants(pif, kern)) {
			kern->ttl[vif] = pif->iface->threshold;
			num++;
		}
	}

	return num;
}

/* A General Query, or a Group-Specific one when @group is set */
static int send_query(struct proxy_iface *pif, int family, inet_addr_t *group)
{
	struct querier *q = querier_of(pif, family);
	int mrt = group ? qval(pif, family, QC_LAST_MEMBER_INTERVAL) : response_interval(pif, family);
	char g[INET_ADDRSTR_LEN] = "all";
	inet_addr_t dst = { 0 }, me;
	uint8_t buf[64];
	size_t len;

	if (group) {
		dst = *group;
		inet_addr2str(group, g, sizeof(g));
	} else
		inet_str2addr(family == AF_INET6 ? "ff02::1" : "224.0.0.1", &dst);

	if (family == AF_INET6)
		len = mld_build_query(buf, q->gen.cur, mrt, group, query_interval(pif, family), robustness(pif, family));
	else
		len = igmp_build_query(buf, q->gen.cur, mrt, group, query_interval(pif, family), robustness(pif, family));

	querier_addr(pif, family, &me);
	if (kern_send(pif->iface, &me, &dst, buf, len)) {
		smclog(LOG_WARNING, "Failed sending %s query on %s: %s", family_name(family),
		       pif->iface->ifname, strerror(errno));
		return -1;
	}

	smclog(LOG_DEBUG, "Sent %s query for %s on %s", family_name(family), g, pif->iface->ifname);

	return 0;
}

/* Query now and start the startup burst, RFC 3376 §8.6 */
static void querier_restart(struct proxy_iface *pif, int family, time_t t)
{
	struct querier *q = querier_of(pif, family);

	q->startup = robustness(pif, family);
	q->next    = t;
}

/*
 * Querier timers of one family on a downstream interface.  Taking over
 * starts with a query burst, then one per interval.
 */
static void querier_tick(struct proxy_iface *pif, int family, time_t t)
{
	struct querier *q = querier_of(pif, family);
	inet_addr_t me;

	if (!active(pif, family))
		return;

	if (querier_addr(pif, family, &me) < 0) {
		if (q->me) {
			smclog(LOG_INFO, "No address on %s, giving up %s querier duties",
			       pif->iface->ifname, family_name(family));
			q->me = 0;
		}
		return;
	}

	if (!q->me) {
		if (!is_anyaddr(&q->other) && q->expires > t)
			return;

		smclog(LOG_INFO, "Assuming %s %squerier duties on %s", family_name(family),
		       is_anyaddr(&me) ? "proxy " : "", pif->iface->ifname);
		q->me = 1;
		querier_restart(pif, family, t);
	}

	if (q->next > t)
		return;

	/* e.g. a link-local address still tentative, try again shortly */
	if (send_query(pif, family, NULL)) {
		q->next = t + 1;
		return;
	}

	if (q->startup)
		q->startup--;
	q->next = t + (q->startup ? startup_interval(pif, family) : query_interval(pif, family));
}

/* A port of @bridge started forwarding, RFC 4541 §2.1.1 */
void proxy_topology(int bridge, int port)
{
	struct proxy_iface *pif;
	time_t t = now();
	size_t i;

	if (!settings[TOPOLOGY_QUERY].val)
		return;

	TAILQ_FOREACH(pif, &pif_list, link) {
		char ifname[IFNAMSIZ];
		int me = 0;

		if (pif->role != PROXY_DOWNSTREAM)
			continue;
		if (pif->iface->ifindex != bridge && pif->parent != bridge)
			continue;

		for (i = 0; i < NELEMS(pif->querier); i++) {
			if (!pif->querier[i].me)
				continue;

			querier_restart(pif, family_of(i), t);
			me = 1;
		}

		if (me)
			smclog(LOG_INFO, "Port %s forwarding, querying %s",
			       if_indextoname(port, ifname) ? ifname : "?", pif->iface->ifname);
	}
}

/*
 * Age a membership; it falls back to INCLUDE mode when the group timer
 * runs out and goes away when nothing is left.
 */
static void member_age(struct member *m, time_t t)
{
	const char *ifname = m->pif->iface->ifname;
	inet_addr_t group = m->group;
	struct source *s, *tmp;
	int changed = 0;

	TAILQ_FOREACH_SAFE(s, &m->sources, link, tmp) {
		if (s->expires > t)
			continue;

		TAILQ_REMOVE(&m->sources, s, link);
		free(s);
		changed = 1;
	}

	if (m->exclude && m->expires <= t) {
		m->exclude = 0;
		changed = 1;
	}

	if (!changed)
		return;

	if (!m->exclude && TAILQ_EMPTY(&m->sources)) {
		char g[INET_ADDRSTR_LEN];

		smclog(LOG_INFO, "Membership for %s on %s timed out",
		       inet_addr2str(&group, g, sizeof(g)), ifname);
		script_member("leave", ifname, &group);
		member_del(m->pif, m);
	}

	membership_changed(&group);
}

/* The rest of the group-specific queries, then the timeout */
static void last_member(void *arg)
{
	struct member *m = arg;

	if (m->leaving > 1) {
		m->leaving--;
		send_query(m->pif, m->group.ss_family, &m->group);
		return;
	}

	/* timers fire up to 250 ms early, maybe before the second turns */
	leaving_stop(m);
	member_age(m, now() + 1);
}

/*
 * Query the group, the first at once, RFC 3376 §6.6.3.1, the rest one
 * last member interval apart.
 */
static void leaving_start(struct member *m)
{
	char g[INET_ADDRSTR_LEN];

	smclog(LOG_INFO, "Leave for %s on %s, querying the group",
	       inet_addr2str(&m->group, g, sizeof(g)), m->pif->iface->ifname);

	leaving_stop(m);
	send_query(m->pif, m->group.ss_family, &m->group);
	m->leaving = robustness(m->pif, m->group.ss_family);
	timer_add(qval(m->pif, m->group.ss_family, QC_LAST_MEMBER_INTERVAL), last_member, m);
}

/* Age memberships once a second, except those timed by last_member() */
static void sweep(void *arg)
{
	struct proxy_iface *pif;
	time_t t = now();

	(void)arg;
	TAILQ_FOREACH(pif, &pif_list, link) {
		struct member *m, *mtmp;

		gen_tick(&pif->querier[0].gen, max_gen(pif, AF_INET), t);
		gen_tick(&pif->querier[1].gen, max_gen(pif, AF_INET6), t);
		if (pif->role != PROXY_DOWNSTREAM)
			continue;

		querier_tick(pif, AF_INET, t);
#ifdef HAVE_IPV6_MULTICAST_HOST
		querier_tick(pif, AF_INET6, t);
#endif
		TAILQ_FOREACH_SAFE(m, &pif->members, link, mtmp) {
			gen_tick(&m->gen, 3, t);
			if (!m->leaving)
				member_age(m, t);
		}
	}
}

static void pif_add(struct iface *iface, int role)
{
	struct proxy_iface *pif;
	size_t i;

	pif = calloc(1, sizeof(*pif));
	if (!pif) {
		smclog(LOG_ERR, "Out of memory in %s()", __func__);
		return;
	}

	pif->iface  = iface;
	pif->role   = role;
	pif->parent = iface_lower(iface);
	TAILQ_INIT(&pif->members);
	for (i = 0; i < NELEMS(pif->sd); i++)
		pif->sd[i] = -1;
	for (i = 0; i < NELEMS(pif->querier); i++) {
		pif->querier[i].gen.cur = max_gen(pif, family_of(i));
		pif->off[i] = iface->qconf[i].off;
	}

	if (TAILQ_EMPTY(&pif_list))
		timer_add(1, sweep, NULL);
	TAILQ_INSERT_TAIL(&pif_list, pif, link);

	if (role == PROXY_UPSTREAM) {
		upstream = pif;
	} else {
		for (i = 0; i < NELEMS(control_groups); i++) {
			inet_addr_t group = { 0 };

			inet_str2addr(control_groups[i], &group);
			if (!active(pif, group.ss_family))
				continue;

			pif->sd[i] = mcgroup_join(iface, NULL, &group);
		}
	}

	smclog(LOG_INFO, "Interface %s is now proxy %s", iface->ifname, role_str(role));

	membership_changed(NULL);
}

static void pif_del(struct proxy_iface *pif)
{
	struct member *m, *tmp;
	size_t i;

	smclog(LOG_INFO, "Interface %s no longer proxy %s", pif->iface->ifname, role_str(pif->role));

	for (i = 0; i < NELEMS(pif->sd); i++) {
		inet_addr_t group = { 0 };

		if (pif->sd[i] == -1)
			continue;

		inet_str2addr(control_groups[i], &group);
		mcgroup_leave(pif->iface, NULL, &group, pif->sd[i]);
	}

	TAILQ_FOREACH_SAFE(m, &pif->members, link, tmp)
		member_del(pif, m);

	if (upstream == pif)
		upstream = NULL;
	TAILQ_REMOVE(&pif_list, pif, link);
	free(pif);

	if (TAILQ_EMPTY(&pif_list))
		timer_del(sweep, NULL);

	membership_changed(NULL);
}

/*
 * Bring the proxy state of @iface in line with its configured role,
 * called whenever its VIFs or its phyint line change.
 */
void proxy_sync(struct iface *iface)
{
	struct proxy_iface *pif;
	int role = iface->proxy;

	if (iface->vif == NO_VIF && iface->mif == NO_VIF)
		role = PROXY_NONE;

	if (role == PROXY_UPSTREAM && upstream && upstream->iface != iface) {
		smclog(LOG_WARNING, "Only one upstream interface is supported, %s is, ignoring %s",
		       upstream->iface->ifname, iface->ifname);
		role = PROXY_NONE;
	}

	pif = pif_find(iface);
	if (pif && pif->role == role && pif->off[0] == iface->qconf[0].off && pif->off[1] == iface->qconf[1].off) {
		time_t t = now();
		size_t i;

		/* a shorter query interval takes effect at once */
		for (i = 0; i < NELEMS(pif->querier); i++)
			lower(&pif->querier[i].next, t + query_interval(pif, family_of(i)));
		return;
	}

	if (pif)
		pif_del(pif);
	if (role != PROXY_NONE)
		pif_add(iface, role);
}

/* A downstream interface this report may come from, or NULL */
static struct proxy_iface *downstream(struct iface *iface, inet_addr_t *group)
{
	struct proxy_iface *pif;

	pif = pif_find(iface);
	if (!pif || pif->role != PROXY_DOWNSTREAM)
		return NULL;
	if (!is_multicast(group) || is_linklocal_mcast(group))
		return NULL;
	if (!active(pif, group->ss_family) || !allowed(iface, group))
		return NULL;

	return pif;
}

/*
 * Querier election, lowest address wins, RFC 3376 §6.6.2 and RFC 3810
 * §7.6.2.  A group-specific query lowers our group timer, §6.6.1.
 */
void proxy_query(struct iface *iface, inet_addr_t *src, inet_addr_t *group, int mrt, int gen)
{
	char s[INET_ADDRSTR_LEN];
	struct proxy_iface *pif;
	struct querier *q;
	struct member *m;
	inet_addr_t me;
	time_t t = now();
	int cmp;

	pif = pif_find(iface);
	if (!pif)
		return;

	/* proxy queries from 0.0.0.0 or :: never win */
	if (is_anyaddr(src))
		return;

	if (!active(pif, src->ss_family))
		return;

	q = querier_of(pif, src->ss_family);
	gen_seen(&q->gen, gen, t + group_interval(pif, src->ss_family));

	if (pif->role != PROXY_DOWNSTREAM)
		return;

	inet_addr2str(src, s, sizeof(s));
	if (q->me) {
		/* any real querier beats our proxy queries */
		if (querier_addr(pif, src->ss_family, &me) > 0 && inet_addr_cmp(src, &me) >= 0)
			return;

		smclog(LOG_INFO, "Querier %s on %s wins, standing down", s, iface->ifname);
		q->me = 0;
	} else {
		cmp = is_anyaddr(&q->other) ? -1 : inet_addr_cmp(src, &q->other);
		if (cmp > 0)
			return;
		if (cmp < 0)
			smclog(LOG_INFO, "New %s querier %s on %s", family_name(src->ss_family), s, iface->ifname);
	}

	q->other   = *src;
	q->expires = t + other_querier_interval(pif, src->ss_family);

	if (is_anyaddr(group))
		return;

	m = member_find(pif, group);
	if (m && m->exclude)
		lower(&m->expires, t + robustness(pif, src->ss_family) * mrt);
}

/* IGMPv1/v2 and MLDv1 report, or a v3 EXCLUDE record: any source wanted */
void proxy_report(struct iface *iface, inet_addr_t *src, inet_addr_t *group, int gen)
{
	char g[INET_ADDRSTR_LEN], s[INET_ADDRSTR_LEN];
	struct proxy_iface *pif;
	struct member *m;
	time_t t = now();
	int changed = 0;

	pif = downstream(iface, group);
	if (!pif)
		return;

	m = member_get(pif, src, group, 1, &changed);
	if (!m)
		return;

	m->expires = t + group_interval(pif, group->ss_family);
	leaving_stop(m);
	gen_seen(&m->gen, gen, m->expires);

	smclog(LOG_INFO, "Member report for %s from %s on %s, v%d", inet_addr2str(group, g, sizeof(g)),
	       inet_addr2str(src, s, sizeof(s)), iface->ifname, gen);

	if (changed)
		membership_changed(group);
}

/* IGMPv3 or MLDv2 INCLUDE/ALLOW record: these sources wanted */
void proxy_include(struct iface *iface, inet_addr_t *src, inet_addr_t *group, inet_addr_t *srcs, int num)
{
	char g[INET_ADDRSTR_LEN], s[INET_ADDRSTR_LEN];
	struct proxy_iface *pif;
	struct member *m;
	time_t expires;
	int changed = 0;
	int i;

	pif = downstream(iface, group);
	if (!pif)
		return;

	m = member_get(pif, src, group, 0, &changed);
	if (!m)
		return;

	expires = now() + group_interval(pif, group->ss_family);
	for (i = 0; i < num; i++) {
		if (source_refresh(m, &srcs[i], expires))
			changed = 1;
	}

	smclog(LOG_INFO, "Member report for %s from %s on %s, v3 with %d sources",
	       inet_addr2str(group, g, sizeof(g)), inet_addr2str(src, s, sizeof(s)),
	       iface->ifname, num);

	if (changed)
		membership_changed(group);
}

/* Returns the member to act on, or NULL to ignore the leave */
static struct member *leaving(struct iface *iface, inet_addr_t *src, inet_addr_t *group, int gen)
{
	char g[INET_ADDRSTR_LEN], s[INET_ADDRSTR_LEN];
	struct proxy_iface *pif;
	struct querier *q;
	struct member *m;
	const char *why;

	pif = downstream(iface, group);
	if (!pif)
		return NULL;

	q = querier_of(pif, group->ss_family);
	m = member_find(pif, group);
	if (!m)
		why = "not a member";
	else if (!q->me)
		why = "not querier";
	else if (m->gen.cur == 1 || (m->gen.cur == 2 && gen == 3))
		why = "older hosts present";
	else
		return m;

	smclog(LOG_DEBUG, "Leave for %s from %s on %s ignored, %s", inet_addr2str(group, g, sizeof(g)),
	       inet_addr2str(src, s, sizeof(s)), iface->ifname, why);

	return NULL;
}

/* IGMPv2 leave, MLDv1 done, or a v3 TO_IN({}) record */
void proxy_leave(struct iface *iface, inet_addr_t *src, inet_addr_t *group, int gen)
{
	struct member *m;
	time_t t = now();

	m = leaving(iface, src, group, gen);
	if (m && m->exclude && lower(&m->expires, t + last_member_time(m->pif, group->ss_family)))
		leaving_start(m);
}

/* IGMPv3 or MLDv2 BLOCK record: these sources no longer wanted */
void proxy_block(struct iface *iface, inet_addr_t *src, inet_addr_t *group, inet_addr_t *srcs, int num)
{
	struct member *m;
	time_t t = now();
	int lowered = 0;
	int i;

	m = leaving(iface, src, group, 3);
	if (!m || m->exclude)
		return;

	for (i = 0; i < num; i++) {
		struct source *s;

		s = source_find(m, &srcs[i]);
		if (s)
			lowered |= lower(&s->expires, t + last_member_time(m->pif, group->ss_family));
	}

	if (lowered)
		leaving_start(m);
}

/* The elected querier of @family on @pif, NULL when none */
static const char *querier_str(struct proxy_iface *pif, int family, char *buf, size_t len)
{
	struct querier *q = querier_of(pif, family);
	inet_addr_t me;

	if (q->me) {
		querier_addr(pif, family, &me);
		return inet_addr2str(&me, buf, len);
	}
	if (!is_anyaddr(&q->other))
		return inet_addr2str(&q->other, buf, len);

	return NULL;
}

/* Seconds until the membership times out, the longest of its timers */
static long remaining(time_t expires, time_t t)
{
	return expires > t ? (long)(expires - t) : 0;
}

static long member_timeout(struct member *m, time_t t)
{
	struct source *s;
	time_t expires = m->exclude ? m->expires : 0;

	TAILQ_FOREACH(s, &m->sources, link) {
		if (s->expires > expires)
			expires = s->expires;
	}

	return remaining(expires, t);
}

static int show_member(int sd, struct proxy_iface *pif, struct member *m, time_t t)
{
	char g[INET_ADDRSTR_LEN], a[INET_ADDRSTR_LEN];
	struct source *s;
	char line[256];

	snprintf(line, sizeof(line), "%-42s %-16s %-8s %7ld ", inet_addr2str(&m->group, g, sizeof(g)),
		 pif->iface->ifname, m->exclude ? "exclude" : "include", member_timeout(m, t));
	if (ipc_send(sd, line, strlen(line)) < 0)
		return -1;

	TAILQ_FOREACH(s, &m->sources, link) {
		snprintf(line, sizeof(line), "%s%s", s == TAILQ_FIRST(&m->sources) ? "" : ",",
			 inet_addr2str(&s->addr, a, sizeof(a)));
		if (ipc_send(sd, line, strlen(line)) < 0)
			return -1;
	}

	return ipc_send(sd, "\n", 1);
}

static int show_member_json(int sd, struct proxy_iface *pif, struct member *m, time_t t, int first)
{
	char g[INET_ADDRSTR_LEN], a[INET_ADDRSTR_LEN];
	struct source *s;
	char line[256];

	snprintf(line, sizeof(line), "%s{\"group\":\"%s\",\"interface\":\"%s\",\"mode\":\"%s\","
		 "\"timeout\":%ld,\"uptime\":%ld,\"last-reporter\":\"%s\",\"sources\":[", first ? "" : ",",
		 inet_addr2str(&m->group, g, sizeof(g)), pif->iface->ifname, m->exclude ? "exclude" : "include",
		 member_timeout(m, t), (long)(t - m->created), inet_addr2str(&m->reporter, a, sizeof(a)));
	if (ipc_send(sd, line, strlen(line)) < 0)
		return -1;

	TAILQ_FOREACH(s, &m->sources, link) {
		snprintf(line, sizeof(line), "%s{\"address\":\"%s\",\"timeout\":%ld,\"uptime\":%ld}",
			 s == TAILQ_FIRST(&m->sources) ? "" : ",", inet_addr2str(&s->addr, a, sizeof(a)),
			 remaining(s->expires, t), (long)(t - s->created));
		if (ipc_send(sd, line, strlen(line)) < 0)
			return -1;
	}

	return ipc_send(sd, "]}", 2);
}

static int show_pif_json(int sd, struct proxy_iface *pif, int first)
{
	char q4[INET_ADDRSTR_LEN], q6[INET_ADDRSTR_LEN];
	char q4_field[INET_ADDRSTR_LEN + 2], q6_field[INET_ADDRSTR_LEN + 2];
	const char *q;
	char line[256];

	q = querier_str(pif, AF_INET, q4, sizeof(q4));
	snprintf(q4_field, sizeof(q4_field), q ? "\"%s\"" : "null", q);
	q = querier_str(pif, AF_INET6, q6, sizeof(q6));
	snprintf(q6_field, sizeof(q6_field), q ? "\"%s\"" : "null", q);

	snprintf(line, sizeof(line), "%s{\"name\":\"%s\",\"role\":\"%s\",\"igmp-querier\":%s,"
		 "\"mld-querier\":%s}", first ? "" : ",", pif->iface->ifname, role_str(pif->role),
		 q4_field, q6_field);

	return ipc_send(sd, line, strlen(line));
}

/* The proxy interfaces, their queriers and the memberships learned */
int proxy_show(int sd, enum show_mode mode)
{
	char q4[INET_ADDRSTR_LEN], q6[INET_ADDRSTR_LEN];
	struct proxy_iface *pif;
	struct member *m;
	time_t t = now();
	const char *hdr;
	char line[256];
	int first;

	if (mode == SHOW_JSON) {
		ipc_send(sd, "{\"members\":{\"interfaces\":[", 26);
		first = 1;
		TAILQ_FOREACH(pif, &pif_list, link) {
			if (show_pif_json(sd, pif, first) < 0)
				return -1;
			first = 0;
		}
		ipc_send(sd, "],\"groups\":[", 12);
		first = 1;
		TAILQ_FOREACH(pif, &pif_list, link) {
			TAILQ_FOREACH(m, &pif->members, link) {
				if (show_member_json(sd, pif, m, t, first) < 0)
					return -1;
				first = 0;
			}
		}
		ipc_send(sd, "]}}\n", 4);
		return 0;
	}

	if (TAILQ_EMPTY(&pif_list))
		return 0;

	if (mode == SHOW_DETAIL) {
		hdr = "IGMP/MLD Proxy Interfaces_\n";
		ipc_send(sd, hdr, strlen(hdr));
		snprintf(line, sizeof(line), "%-16s %-10s %-15s %s=\n", "PHYINT", "ROLE", "IGMP QUERIER", "MLD QUERIER");
		ipc_send(sd, line, strlen(line));
		TAILQ_FOREACH(pif, &pif_list, link) {
			const char *a = querier_str(pif, AF_INET, q4, sizeof(q4));
			const char *b = querier_str(pif, AF_INET6, q6, sizeof(q6));

			snprintf(line, sizeof(line), "%-16s %-10s %-15s %s\n", pif->iface->ifname,
				 role_str(pif->role), a ? a : "", b ? b : "");
			if (ipc_send(sd, line, strlen(line)) < 0)
				return -1;
		}
	}

	hdr = "IGMP/MLD Proxy Memberships_\n";
	ipc_send(sd, hdr, strlen(hdr));
	snprintf(line, sizeof(line), "%-42s %-16s %-8s %7s  %s=\n", "GROUP", "PHYINT", "MODE",
		 "TIMEOUT", "SOURCES");
	ipc_send(sd, line, strlen(line));
	TAILQ_FOREACH(pif, &pif_list, link) {
		TAILQ_FOREACH(m, &pif->members, link) {
			if (show_member(sd, pif, m, t) < 0)
				return -1;
		}
	}

	return 0;
}

/* Querier status of one family on a downstream interface */
static int show_querier(int sd, struct proxy_iface *pif, int family, time_t t, enum show_mode mode, int first)
{
	char addr[INET_ADDRSTR_LEN], tmo[32], line[256];
	struct querier *q = querier_of(pif, family);
	int version = family == AF_INET6 ? q->gen.cur - 1 : q->gen.cur;
	const char *state;
	inet_addr_t me;

	if (!active(pif, family))
		return 0;

	switch (querier_addr(pif, family, &me)) {
	case 1:  state = "up";    break;
	case 0:  state = "proxy"; break;
	default: state = "down";  break;
	}

	if (!querier_str(pif, family, addr, sizeof(addr)))
		inet_addr2str(&me, addr, sizeof(addr));

	/* the timeout only exists while another querier is elected */
	if (!q->me && !is_anyaddr(&q->other))
		snprintf(tmo, sizeof(tmo), "%ld", remaining(q->expires, t));
	else
		strlcpy(tmo, mode == SHOW_JSON ? "null" : "None", sizeof(tmo));

	if (mode == SHOW_JSON)
		snprintf(line, sizeof(line), "%s{\"interface\":\"%s\",\"family\":\"%s\",\"state\":\"%s\","
			 "\"querier\":\"%s\",\"timeout\":%s,\"interval\":%d,\"router-timeout\":%d,\"version\":%d}",
			 first ? "" : ",", pif->iface->ifname, family == AF_INET6 ? "ipv6" : "ipv4", state,
			 addr, tmo, query_interval(pif, family), other_querier_interval(pif, family), version);
	else
		snprintf(line, sizeof(line), "%-16s %-5s %-6s %-40s %8d %8s %3d\n", pif->iface->ifname,
			 family_name(family), state, addr, query_interval(pif, family), tmo, version);

	if (ipc_send(sd, line, strlen(line)) < 0)
		return -1;

	return 1;
}

/* The querier of each family on each downstream interface */
int proxy_show_querier(int sd, enum show_mode mode)
{
	struct proxy_iface *pif;
	time_t t = now();
	int first = 1, rc;
	char line[256];

	if (mode != SHOW_JSON) {
		if (TAILQ_EMPTY(&pif_list))
			return 0;

		ipc_send(sd, "IGMP/MLD Queriers_\n", 19);
		snprintf(line, sizeof(line), "%-16s %-5s %-6s %-40s %8s %8s %3s=\n", "PHYINT", "PROTO",
			 "STATE", "QUERIER", "INTERVAL", "TIMEOUT", "VER");
		ipc_send(sd, line, strlen(line));
	} else
		ipc_send(sd, "{\"querier\":[", 12);

	TAILQ_FOREACH(pif, &pif_list, link) {
		if (pif->role != PROXY_DOWNSTREAM)
			continue;

		rc = show_querier(sd, pif, AF_INET, t, mode, first);
		if (rc < 0)
			return -1;
		first = first && !rc;
#ifdef HAVE_IPV6_MULTICAST_HOST
		rc = show_querier(sd, pif, AF_INET6, t, mode, first);
		if (rc < 0)
			return -1;
		first = first && !rc;
#endif
	}

	if (mode == SHOW_JSON)
		ipc_send(sd, "]}\n", 3);

	return 0;
}

/* Drop the memberships and routes a reloaded smcroute.conf no longer allows */
void proxy_reload_end(void)
{
	struct proxy_iface *pif;
	int changed = 0;

	TAILQ_FOREACH(pif, &pif_list, link) {
		struct member *m, *tmp;

		TAILQ_FOREACH_SAFE(m, &pif->members, link, tmp) {
			char g[INET_ADDRSTR_LEN];

			if (allowed(pif->iface, &m->group))
				continue;

			smclog(LOG_INFO, "Membership for %s on %s denied by mfilter",
			       inet_addr2str(&m->group, g, sizeof(g)), pif->iface->ifname);
			script_member("leave", pif->iface->ifname, &m->group);
			member_del(pif, m);
			changed = 1;
		}
	}

	if (changed)
		upstream_sync(NULL);
	mroute_update_group(NULL);
}

void proxy_exit(void)
{
	struct proxy_iface *pif, *tmp;

	TAILQ_FOREACH_SAFE(pif, &pif_list, link, tmp)
		pif_del(pif);
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "linux"
 * End:
 */
