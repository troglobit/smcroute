/* Simple .conf file parser for smcroute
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
#include <glob.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#ifdef HAVE_LIBUTIL_H
#include <libutil.h>
#elif defined(HAVE_UTIL_H)
#include <util.h>
#endif

#include "log.h"
#include "conf.h"
#include "iface.h"
#include "mroute.h"
#include "pending.h"
#include "proxy.h"
#include "script.h"
#include "mcgroup.h"
#include "util.h"


#define DEBUG(fmt, args...) do {					\
	if (conf)							\
		smclog(LOG_DEBUG, "%s line %zu: " fmt, conf->file,	\
		       conf->lineno, ##args);				\
	else								\
		smclog(LOG_DEBUG, "ipc: " fmt, ##args);			\
	} while (0)
#define INFO(fmt, args...) do {						\
	if (conf)							\
		smclog(LOG_INFO, "%s line %zu: " fmt, conf->file,	\
			conf->lineno, ##args);				\
	else								\
		smclog(LOG_INFO, "ipc: " fmt, ##args);			\
	} while (0)

#define MAX_INCLUDE_DEPTH 8

#define WARN(fmt, args...) do {						\
	if (conf)							\
		smclog(LOG_WARNING, "%s line %zu: " fmt, conf->file,	\
		       conf->lineno, ##args);				\
	else								\
		smclog(LOG_WARNING, "ipc: " fmt, ##args);		\
	if (conf_vrfy || !conf)						\
		rc++;							\
	} while (0)

/* Used only for verifying .conf files */
static int conf_vrfy_vif;

static char *pop_token(char **line)
{
	char *end, *token;

	if (!line)
		return NULL;

	token = *line;
	if (!token)
		return NULL;

	/* Find start of token, skip whitespace. */
	while (*token && isspace((int)*token))
		token++;

	/* Find end of token. */
	end = token;
	while (*end && !isspace((int)*end))
		end++;
	if (end == token) {
		*line = NULL;
		return NULL;
	}

	if (*end == '\0') {
		*line = NULL;
	} else {
		*end = 0;		/* Terminate token. */
		*line = end + 1;
	}

	return token;
}

static int match(char *keyword, char *token)
{
	size_t len;

	if (!keyword || !token)
		return 0;

	len = strlen(keyword);
	return !strncmp(keyword, token, len);
}

/* The N of e.g. igmpvN, 0 if @token is something else */
static int version(const char *token, const char *proto, int max)
{
	size_t len = strlen(proto);

	if (strncmp(token, proto, len) || token[len] < '1' || token[len] > '0' + max || token[len + 1])
		return 0;

	return token[len] - '0';
}

/* inet_str2addr() selects IPv6 for colon-delimited addresses.  Check
 * before splitting off prefixes so deferred rules retain their text. */
static int mixed_family(const char *source, const char *group)
{
	if (!source)
		return 0;

	return (memchr(source, ':', strcspn(source, "/")) != NULL) !=
	       (memchr(group, ':', strcspn(group, "/")) != NULL);
}

int conf_mgroup(struct conf *conf, int cmd, char *iif, char *source, char *group)
{
	inet_addr_t src = { 0 }, grp = { 0 };
	int src_len = 0;
	int grp_len = 0;
	int len_max;
	int family;
	int rc = 0;

	if (!iif || !group) {
		errno = EINVAL;
		return CONF_INVALID;
	}
	if (mixed_family(source, group)) {
		WARN("join: Source %s is not the same address family as the group", source);
		errno = EAFNOSUPPORT;
		goto invalid;
	}
	if (conf && !iface_exist(iif))
		return conf_vrfy ? 0 : pending_add_mgroup(iif, source, group);

	grp_len = is_range(group);
	if (inet_str2addr(group, &grp) || !is_multicast(&grp)) {
		WARN("join: Invalid multicast group: %s", group);
		goto invalid;
	}
	family = grp.ss_family;

#ifdef HAVE_IPV6_MULTICAST_HOST
	if (family == AF_INET6)
		len_max = 128;
	else
#endif
	len_max = 32;
	if (grp_len < 0 || grp_len > len_max) {
		WARN("join: Invalid group prefix length (0-%d): %d", len_max, grp_len);
		goto invalid;
	}
	if (!grp_len)
		grp_len = len_max;

	if (source) {
		src_len = is_range(source);
		if (src_len < 0 || src_len > len_max) {
			WARN("join: Invalid source prefix length (0-%d): %d", len_max, src_len);
			goto invalid;
		}

		if (inet_str2addr(source, &src)) {
			WARN("join: Invalid multicast source: %s", source);
			goto invalid;
		}
	} else
		inet_anyaddr(family, &src);
	if (!src_len)
		src_len = len_max;

	if (!conf_vrfy) {
		if (cmd)
			mroute_ensure_vif(iif);
		rc = mcgroup_action(cmd, iif, &src, src_len, &grp, grp_len);
	}
	return rc;

invalid:
	return conf ? rc : CONF_INVALID;
}

static int conf_mfilter(struct conf *conf, char *iif, char *group, int deny)
{
	inet_addr_t grp = { 0 };
	char *plen;
	int rc = 0;
	int len;

	if (!group || deny < 0) {
		WARN("mfilter: missing %s", group ? "allow or deny" : "group");
		return 1;
	}

	plen = strchr(group, '/');
	if (plen)
		*plen++ = 0;

	if (inet_str2addr(group, &grp) || !is_multicast(&grp)) {
		WARN("mfilter: Invalid multicast group: %s", group);
		return 1;
	}

	len = inet_max_len(&grp);
	if (plen) {
		char *end;
		long val = strtol(plen, &end, 10);

		if (!*plen || *end || val < 1 || val > len) {
			WARN("mfilter: Invalid group prefix length (1-%d): %s", len, plen);
			return 1;
		}
		len = val;
	}

	if (proxy_filter(iif, &grp, len, deny)) {
		WARN("mfilter: %s", strerror(errno));
		return 1;
	}
	(void)rc;		/* only WARN() sets it */

	return 0;
}

/* Classify so the user does not need debug logging to see the cause. */
#define WARN_UNUSABLE_PHYINT(role, ifname) do {				\
		struct iface *_if = iface_find_by_name(ifname);		\
		if (!_if)						\
			WARN("mroute: " role " %s is not a known phyint", ifname); \
		else if ((_if->flags & IFF_MULTICAST) != IFF_MULTICAST)	\
			WARN("mroute: " role " %s is not multicast capable", ifname); \
		else							\
			WARN("mroute: " role " %s has no VIF, VIF table exhausted?", ifname); \
	} while (0)

int conf_mroute(struct conf *conf, int cmd, char *iif, char *source, char *group, char *oif[], int num)
{
	struct ifmatch state_in, state_out;
	struct mroute mroute = { 0 };
	struct iface *iface_in, *iface;
	int oif_unresolved = 0;
	int len_max;
	int family;
	int rc = 0;
	int vif;

	if (!iif || !group) {
		errno = EINVAL;
		return CONF_INVALID;
	}
	if (mixed_family(source, group)) {
		WARN("mroute: Source %s is not the same address family as the group", source);
		errno = EAFNOSUPPORT;
		goto invalid;
	}
	if (conf && !iface_exist(iif))
		return conf_vrfy ? 0 : pending_add_mroute(iif, source, group, oif, num);

	mroute.len = is_range(group);
	if (inet_str2addr(group, &mroute.group) || !is_multicast(&mroute.group)) {
		WARN("mroute: Invalid multicast group: %s", group);
		goto invalid;
	}
	family = mroute.group.ss_family;

#ifdef HAVE_IPV6_MULTICAST_HOST
	if (family == AF_INET6)
		len_max = 128;
	else
#endif
		len_max = 32;
	if (mroute.len < 0 || mroute.len > len_max) {
		WARN("mroute: Invalid multicast group prefix length, %d", mroute.len);
		goto invalid;
	}
	if (!mroute.len)
		mroute.len = len_max;

	if (source) {
		mroute.src_len = is_range(source);
		if (mroute.src_len < 0 || mroute.src_len > len_max) {
			WARN("mroute: invalid prefix length: %d", mroute.src_len);
			goto invalid;
		}

		if (inet_str2addr(source, &mroute.source)) {
			WARN("mroute: Invalid source address: %s", source);
			goto invalid;
		}
	} else {
		inet_anyaddr(family, &mroute.source);
		mroute.src_len = 0;
	}
	if (!mroute.src_len)
		mroute.src_len = len_max;

	if (!conf_vrfy && cmd) {
		mroute_ensure_vif(iif);
		for (int i = 0; i < num; i++)
			mroute_ensure_vif(oif[i]);
	}

	iface_match_init(&state_in);
	DEBUG("mroute: checking for input iface %s ...", iif);
	while (iface_match_vif_by_name(iif, &state_in, &iface_in) != NO_VIF) {
		char src[INET_ADDRSTR_LEN], grp[INET_ADDRSTR_LEN];

		vif = iface_get_vif(family, iface_in);
		DEBUG("mroute: input iface %s has vif %d", iif, vif);
		mroute.inbound = vif;

		for (int i = 0; i < num; i++) {
			int matched = 0;

			iface_match_init(&state_out);

			DEBUG("mroute: checking for %s ...", oif[i]);
			while (iface_match_vif_by_name(oif[i], &state_out, &iface) != NO_VIF) {
				vif = iface_get_vif(family, iface);
				if (vif == NO_VIF)
					continue;

				if (vif == mroute.inbound && cmd) {
					/* In case of wildcard match in==out is normal, so don't complain */
					if (!ifname_is_wildcard(iif) && !ifname_is_wildcard(oif[i]))
						INFO("mroute: Same outbound interface (%s) as inbound (%s) may cause routing loops.",
						     oif[i], iface_in->ifname);
				}

				/* Use configured TTL threshold for the output phyint */
				mroute.ttl[vif] = iface->threshold;
				matched = 1;
			}
			if (!state_out.match_count || (!conf && !matched)) {
				int defer = cmd && !conf_vrfy && !iface_exist(oif[i]);

				if (defer)
					oif_unresolved = 1;
				else {
					WARN_UNUSABLE_PHYINT("outbound", oif[i]);
					if (!conf)
						return 1;
				}
			}
		}

		if (conf_vrfy)
			continue;

		if (cmd) {
			smclog(LOG_DEBUG, "mroute: adding route from %s (%s/%u,%s/%u)", iface_in->ifname,
			       inet_addr2str(&mroute.source, src, sizeof(src)), mroute.src_len,
			       inet_addr2str(&mroute.group, grp, sizeof(grp)), mroute.len);
			if (mroute_add_route(&mroute))
				rc = -1;
		} else {
			smclog(LOG_DEBUG, "mroute: deleting route from %s (%s/%u,%s/%u)", iface_in->ifname,
			       inet_addr2str(&mroute.source, src, sizeof(src)), mroute.src_len,
			       inet_addr2str(&mroute.group, grp, sizeof(grp)), mroute.len);
			if (mroute_del_route(&mroute))
				rc = -1;
		}
	}

	if (!state_in.match_count) {
		WARN_UNUSABLE_PHYINT("inbound", iif);
		rc = -1;
	} else if (oif_unresolved) {
		pending_add_mroute(iif, source, group, oif, num);
	}

	return rc;

invalid:
	return conf ? rc : CONF_INVALID;
}

static int conf_phyint(struct conf *conf, int enable, char *iif, const struct phyint *opt)
{
	(void)conf;

	if (conf_vrfy) {
		struct iface *iface;
		struct ifmatch ifm;

		iface_match_init(&ifm);
		iface = iface_match_by_name(iif, 1, &ifm);
		if (!iface)
			return 1;

		iface->vif = conf_vrfy_vif;
		iface->mif = conf_vrfy_vif++;

		return 0;
	}

	if (enable)
		return mroute_add_vif(iif, opt);

	return mroute_del_vif(iif);
}

/*
 * This function parses the given configuration file according to the
 * below format rules.  Joins multicast groups and creates multicast
 * routes accordingly in the kernel.  Whitespace is ignored.
 *
 * Format:
 *    global-query-interval <1-1024>
 *    global-response-interval <1-1024>
 *    global-last-member-interval <1-1024>
 *    robustness <2-10>
 *    router-timeout <1-1024>
 *    topology-query <on|off>
 *    router-alert <on|off>
 *    proxy-limit <0-1000000>
 *    phyint IFNAME <enable|disable> [mrdisc] [upstream|downstream] [proxy-querier] [ttl-threshold <1-255>] [QUERIER ...]
 *
 *    QUERIER: igmp-mrdisc, mld-mrdisc, igmp <on|off>, mld <on|off>, igmpv<1-3>, mldv<1-2>, and
 *             query-interval <1-1024>, response-interval <1-1024>,
 *             last-member-interval <1-1024>, robustness <2-10>,
 *             each also with an igmp- or mld- prefix
 *    mfilter  [from IFNAME] <allow|deny> group MCGROUP
 *    mgroup   from IFNAME [source ADDRESS] group MCGROUP
 *    mroute   from IFNAME source ADDRESS   group MCGROUP to IFNAME [IFNAME ...]
 *    include FILEPATTERN
 */
int conf_parse(struct conf *conf, int do_vifs)
{
	char *buf, *line;
	int rc = 0;
	FILE *fp;

	fp = fopen(conf->file, "r");
	if (!fp) {
		if (errno == ENOENT)
			smclog(LOG_NOTICE, "Configuration file %s does not exist", conf->file);
		else
			smclog(LOG_WARNING, "Failed opening %s: %s", conf->file, strerror(errno));

		if (!conf_vrfy)
			smclog(LOG_NOTICE, "Continuing anyway, waiting for client to connect.");

		return 1;
	}

	while ((buf = fparseln(fp, NULL, &conf->lineno, NULL, FPARSELN_UNESCCOMM))) {
		struct phyint opt = { .threshold = DEFAULT_THRESHOLD };
		int   op = 0, num = 0, enable = do_vifs;
		char *oif[MAX_MC_VIFS];
		char *include = NULL;
		char *source = NULL;
		char *group  = NULL;
		char *iif = NULL;
		char *ttl = NULL;
		int   deny = -1;
		char *token;
		int   timer;
		int   ver;
		glob_t gl;
		size_t i;

		line = buf;

		DEBUG("%s", line);
		while ((token = pop_token(&line))) {
			if (!op) {
				if (match("mgroup", token)) {
					op = MGROUP;
				} else if (match("ssmgroup", token)) {
					op = MGROUP; /* Compat */
				} else if (match("mroute", token)) {
					op = MROUTE;
				} else if (match("mfilter", token)) {
					op = MFILTER;
				} else if (match("phyint", token)) {
					op = PHYINT;
					iif = pop_token(&line);
					if (!iif) {
						WARN("phyint missing interface pattern");
						goto next;
					}
				} else if (match("include", token)) {
					op = INCLUDE;
					include = pop_token(&line);
					smclog(LOG_DEBUG, "Found include --> %s", include);
					break;
				} else if ((timer = proxy_conf(token, pop_token(&line)))) {
					if (timer < 0)
						WARN("%s: value out of range", token);
					goto next;
				} else {
					WARN("Unknown command %s, skipping.", token);
					goto next;
				}
			}

			if (match("from", token)) {
				iif = pop_token(&line);
			} else if (match("source", token)) {
				source = pop_token(&line);
			} else if (match("group", token)) {
				group = pop_token(&line);
			} else if (match("to", token)) {
				while ((token = pop_token(&line))) {
					if (num == (int)NELEMS(oif)) {
						WARN("Too many outbound interfaces, max %zu", NELEMS(oif));
						goto next;
					}
					oif[num++] = token;
				}
			} else if (match("allow", token)) {
				deny = 0;
			} else if (match("deny", token)) {
				deny = 1;
			} else if (match("enable", token)) {
				enable = 1;
			} else if (match("disable", token)) {
				enable = 0;
			} else if (match("mrdisc", token)) {
				opt.mrdisc = MRDISC_IGMP | MRDISC_MLD;
			} else if (!strcmp(token, "igmp-mrdisc")) {
				opt.mrdisc |= MRDISC_IGMP;
			} else if (!strcmp(token, "mld-mrdisc")) {
				opt.mrdisc |= MRDISC_MLD;
			} else if (match("upstream", token)) {
				opt.proxy = PROXY_UPSTREAM;
			} else if (match("downstream", token)) {
				opt.proxy = PROXY_DOWNSTREAM;
			} else if (match("proxy-querier", token)) {
				opt.proxy_querier = 1;
			} else if (match("ttl-threshold", token)) {
				ttl = pop_token(&line);
			} else if (!strcmp(token, "igmp") || !strcmp(token, "mld")) {
				char *arg = pop_token(&line);

				if (arg && !strcmp(arg, "off"))
					opt.qconf[token[0] == 'm'].off = 1;
				else if (!arg || strcmp(arg, "on"))
					WARN("phyint %s %s: expected on or off", iif ? iif : "", token);
			} else if ((ver = version(token, "igmpv", 3))) {
				opt.qconf[0].gen = ver;
			} else if ((ver = version(token, "mldv", 2))) {
				opt.qconf[1].gen = ver + 1;
			} else if (proxy_conf_phyint(NULL, token, NULL)) {
				if (proxy_conf_phyint(&opt, token, pop_token(&line)) < 0)
					WARN("phyint %s %s: value out of range", iif ? iif : "", token);
			}
		}

		if (op == PHYINT && iif && !iface_exist(iif)) {
			WARN("phyint %s does not exist (yet?) on this system", iif);
			goto next;
		}

		if (ttl) {
			int val = atoi(ttl);

			if (val < 1 || val > 255)
				WARN("phyint %s ttl %s out of range (1-255)", iif ? iif : "", ttl);
			else
				opt.threshold = val;
		}

		switch (op) {
		case EMPTY:
			break;

		case MGROUP:
			if (conf_mgroup(conf, 1, iif, source, group))
				rc = -1;
			break;

		case MROUTE:
			if (conf_mroute(conf, 1, iif, source, group, oif, num))
				rc = -1;
			break;

		case MFILTER:
			if (conf_mfilter(conf, iif, group, deny))
				rc = -1;
			break;

		case PHYINT:
			if (conf_phyint(conf, enable, iif, &opt))
				rc = -1;
			break;

		case INCLUDE:
			if (!include) {
				WARN("include missing file pattern");
				break;
			}
			if (conf->depth >= MAX_INCLUDE_DEPTH) {
				WARN("include nested too deep, max %d, skipping %s", MAX_INCLUDE_DEPTH, include);
				break;
			}
			memset(&gl, 0, sizeof(gl));
			glob(include, 0, NULL, &gl);
			for (i = 0; i < gl.gl_pathc; i++) {
				struct conf inc = { .file = gl.gl_pathv[i], .depth = conf->depth + 1 };

				smclog(LOG_DEBUG, "Glob expansion to %s ...", gl.gl_pathv[i]);
				if (conf_parse(&inc, do_vifs))
					smclog(LOG_WARNING, "Failed reading %s: %s",
					       gl.gl_pathv[i], strerror(errno));
			}
			globfree(&gl);
			break;

		default:
			WARN("Unknown token %d", op);
			break;
		}
next:
		free(buf);
	}

	fclose(fp);

	if (rc) {
		errno = EOPNOTSUPP;
		return 1;
	}

	return 0;
}

/* Parse .conf file and setup routes */
int conf_read(char *file, int do_vifs)
{
	struct conf conf = { .file = file };

	proxy_conf_reset();
	if (conf_parse(&conf, do_vifs)) {
		if (errno == EOPNOTSUPP)
			smclog(LOG_WARNING, "Parse error in %s", file);
		return EX_CONFIG;
	}

	if (conf_vrfy)
		return EX_OK;

	return script_exec(NULL);
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "linux"
 * End:
 */
