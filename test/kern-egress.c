/* Unit test of the egress interface cache in kern_send()
 *
 * Verifies, table driven, that the IP_MULTICAST_IF, resp.
 * IPV6_MULTICAST_IF, socket option is set only when the egress
 * interface changes, that a failed setsockopt() does not update the
 * cache, and that the cache is reset when the raw socket is
 * (re)created.
 *
 * Two things are checked per case:
 *
 *  - how many times kern_send() set the egress interface.  The test is
 *    linked with -Wl,--wrap=setsockopt and counts those calls, so a
 *    cache hit (0 calls) and a miss (1 call) are told apart directly.
 *    This is the case that fails if the cache stops working.
 *
 *  - the outcome, with the kernel as the oracle.  It rejects
 *    setsockopt() for a missing ifindex (EADDRNOTAVAIL, resp. ENODEV
 *    for IPv6) and, in the fresh network namespace this test runs in,
 *    a sendto() with the default egress (ifindex 0), or an IPv6 send
 *    on lo, fails with ENETUNREACH because there is no multicast
 *    route.  That shows which egress the socket really used.
 *
 * The cases run in sequence on purpose, the cache carries over from
 * one case to the next.
 *
 * Run as root in its own network namespace, like the test suite
 * does: unshare -mrun --map-auto ./kern-egress
 */
#include "config.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include "conf.h"			/* conf_vrfy */
#include "iface.h"
#include "kern.h"
#include "log.h"			/* log_level */

/* log_level and log_message are defined in log.c, which the test
 * links in; conf_vrfy is defined in smcrouted.c in the daemon */
int conf_vrfy = 0;

#ifndef HAVE_STRUCT_IP_MREQN
int main(void)
{
	puts("SKIP: test targets the struct ip_mreqn egress selection");

	return 77;
}
#else /* HAVE_STRUCT_IP_MREQN */

#define LO_IF  -2			/* runtime ifindex of loopback */
#define NO_IF  999999			/* an ifindex no interface has */

struct testcase {
	const char *description;
	int         family;		/* AF_INET or AF_INET6 */
	int         ifindex;		/* egress ifindex handed to kern_send() */
	int         reinit;		/* recreate the raw socket first */
	struct {
		int rc;			/* kern_send() return code */
		int err;		/* errno when rc is -1 */
		int calls;		/* times the egress iface was set */
	} expected;
};

static int lo;				/* ifindex of loopback */
static int calls;			/* IP{,V6}_MULTICAST_IF setsockopt()s */

static struct testcase tc[] = {
	{ "cold cache: first send sets the egress iface",
	  AF_INET, LO_IF, 0,	{  0, 0, 1 } },
	{ "same ifindex again: cache hit",
	  AF_INET, LO_IF, 0,	{  0, 0, 0 } },
	{ "third send on the same ifindex: still a hit",
	  AF_INET, LO_IF, 0,	{  0, 0, 0 } },
	{ "ifindex 0: miss, kernel default egress has no route",
	  AF_INET, 0, 0,	{ -1, ENETUNREACH, 1 } },
	{ "ifindex 0 again: hit, send still has no route",
	  AF_INET, 0, 0,	{ -1, ENETUNREACH, 0 } },
	{ "back to lo: miss, the cache followed the change",
	  AF_INET, LO_IF, 0,	{  0, 0, 1 } },
	{ "alternating ifaces, like announce_all(): miss on 0",
	  AF_INET, 0, 0,	{ -1, ENETUNREACH, 1 } },
	{ "alternating ifaces, like announce_all(): miss on lo",
	  AF_INET, LO_IF, 0,	{  0, 0, 1 } },
	{ "nonexistent ifindex: kernel rejects setsockopt()",
	  AF_INET, NO_IF, 0,	{ -1, EADDRNOTAVAIL, 1 } },
	{ "same nonexistent ifindex: failure was not cached, set again",
	  AF_INET, NO_IF, 0,	{ -1, EADDRNOTAVAIL, 1 } },
	{ "lo after failures: cache still holds lo, hit",
	  AF_INET, LO_IF, 0,	{  0, 0, 0 } },
	{ "INT_MAX ifindex: boundary, kernel rejects setsockopt()",
	  AF_INET, INT_MAX, 0,	{ -1, EADDRNOTAVAIL, 1 } },
	{ "after re-init: cache reset, miss on lo",
	  AF_INET, LO_IF, 1,	{  0, 0, 1 } },
	{ "after re-init: hit on lo",
	  AF_INET, LO_IF, 0,	{  0, 0, 0 } },
	{ "re-init, then ifindex -1: must not match the empty cache",
	  AF_INET, -1, 1,	{ -1, EADDRNOTAVAIL, 1 } },
	{ "ifindex -1 again: still set, never cached",
	  AF_INET, -1, 0,	{ -1, EADDRNOTAVAIL, 1 } },
	{ "lo after the -1 failures: cache still empty, miss",
	  AF_INET, LO_IF, 0,	{  0, 0, 1 } },

#ifdef HAVE_IPV6_MULTICAST_HOST
	{ "IPv6 cold cache: miss on lo, no route for sendto()",
	  AF_INET6, LO_IF, 0,	{ -1, ENETUNREACH, 1 } },
	{ "IPv6 same ifindex: cache hit",
	  AF_INET6, LO_IF, 0,	{ -1, ENETUNREACH, 0 } },
	{ "IPv6 nonexistent ifindex: kernel rejects setsockopt()",
	  AF_INET6, NO_IF, 0,	{ -1, ENODEV, 1 } },
	{ "IPv6 same nonexistent ifindex: failure was not cached",
	  AF_INET6, NO_IF, 0,	{ -1, ENODEV, 1 } },
	{ "IPv6 lo after failures: cache still holds lo, hit",
	  AF_INET6, LO_IF, 0,	{ -1, ENETUNREACH, 0 } },
	{ "IPv6 INT_MAX ifindex: boundary, kernel rejects setsockopt()",
	  AF_INET6, INT_MAX, 0,	{ -1, ENODEV, 1 } },
	{ "IPv6 back to lo: the failed INT_MAX left lo cached, hit",
	  AF_INET6, LO_IF, 0,	{ -1, ENETUNREACH, 0 } },
	{ "IPv6 after re-init: cache reset, miss on lo",
	  AF_INET6, LO_IF, 1,	{ -1, ENETUNREACH, 1 } },
	{ "IPv6 after re-init: hit on lo",
	  AF_INET6, LO_IF, 0,	{ -1, ENETUNREACH, 0 } },
	{ "IPv4 cache untouched by IPv6 sends: hit on lo",
	  AF_INET, LO_IF, 0,	{  0, 0, 0 } },
#endif
};

#define NELEMS(a) (sizeof(a) / sizeof((a)[0]))

/* kern.c is linked with -Wl,--wrap=setsockopt, count the calls that
 * select the egress interface and pass every call on to libc */
int __real_setsockopt(int sd, int level, int name, const void *val, socklen_t len);
int __wrap_setsockopt(int sd, int level, int name, const void *val, socklen_t len)
{
	if ((level == IPPROTO_IP && name == IP_MULTICAST_IF)
#ifdef HAVE_IPV6_MULTICAST_HOST
	    || (level == IPPROTO_IPV6 && name == IPV6_MULTICAST_IF)
#endif
		)
		calls++;

	return __real_setsockopt(sd, level, name, val, len);
}

/* The loopback interface is down in a fresh network namespace */
static int lo_up(void)
{
	struct ifreq ifr = { 0 };
	int sd, rc = 0;

	sd = socket(AF_INET, SOCK_DGRAM, 0);
	if (sd < 0)
		return -1;

	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
	if (ioctl(sd, SIOCGIFFLAGS, &ifr))
		rc = -1;
	ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
	if (!rc && ioctl(sd, SIOCSIFFLAGS, &ifr))
		rc = -1;
	close(sd);

	return rc;
}

static int reinit(int family)
{
#ifdef HAVE_IPV6_MULTICAST_HOST
	if (family == AF_INET6) {
		kern_mroute6_exit();
		return kern_mroute6_init(0, NULL, NULL);
	}
#endif
	(void)family;
	kern_mroute_exit();

	return kern_mroute_init(0, NULL, NULL);
}

static int run_case(int num, const struct testcase *t)
{
	unsigned char buf[8] = { 0x1f, 0, 0, 0, 0, 0, 0, 0 };
	inet_addr_t src = { 0 }, dst = { 0 };
	struct iface iface = { 0 };
	int rc, err;

	if (t->reinit && reinit(t->family)) {
		printf("FAIL %2d: %s\n          re-init: %s\n", num, t->description, strerror(errno));
		return 1;
	}

	iface.ifindex = t->ifindex == LO_IF ? lo : t->ifindex;
	if (t->family == AF_INET6) {
		inet_str2addr("::1", &src);
		inet_str2addr("ff02::6a", &dst);
	} else {
		inet_str2addr("127.0.0.1", &src);
		inet_str2addr("224.0.0.106", &dst);
	}

	calls = 0;
	errno = 0;
	rc  = kern_send(&iface, &src, &dst, buf, sizeof(buf));
	err = rc == -1 ? errno : 0;

	if (rc == t->expected.rc && err == t->expected.err && calls == t->expected.calls) {
		printf("PASS %2d: %s\n", num, t->description);
		return 0;
	}

	printf("FAIL %2d: %s\n", num, t->description);
	printf("          expected rc %d errno %d (%s) calls %d\n",
	       t->expected.rc, t->expected.err, strerror(t->expected.err), t->expected.calls);
	printf("          got      rc %d errno %d (%s) calls %d\n",
	       rc, err, strerror(err), calls);

	return 1;
}

int main(void)
{
	int have6 = 0, fail = 0, skip = 0;

	lo = if_nametoindex("lo");
	if (!lo) {
		fprintf(stderr, "No loopback interface: %s\n", strerror(errno));
		return 77;
	}
	if (lo_up()) {
		fprintf(stderr, "Cannot bring up lo: %s\n", strerror(errno));
		return 77;
	}
	if (kern_mroute_init(0, NULL, NULL)) {
		if (errno == EPERM || errno == EACCES) {
			puts("SKIP: needs root, e.g. unshare -mrun --map-auto");
			return 77;
		}
		fprintf(stderr, "kern_mroute_init(): %s\n", strerror(errno));
		return 1;
	}
#ifdef HAVE_IPV6_MULTICAST_HOST
	if (kern_mroute6_init(0, NULL, NULL))
		printf("No IPv6 multicast routing (%s), skipping IPv6 cases\n", strerror(errno));
	else
		have6 = 1;
#endif

	printf("kern-egress: lo ifindex %d, %zu cases\n", lo, NELEMS(tc));
	for (size_t i = 0; i < NELEMS(tc); i++) {
		if (tc[i].family == AF_INET6 && !have6) {
			printf("SKIP %2zu: %s\n", i + 1, tc[i].description);
			skip++;
			continue;
		}
		fail += run_case((int)i + 1, &tc[i]);
	}

	kern_mroute_exit();
#ifdef HAVE_IPV6_MULTICAST_HOST
	if (have6)
		kern_mroute6_exit();
#endif

	printf("%zu cases: %zu passed, %d failed, %d skipped\n", NELEMS(tc),
	       NELEMS(tc) - fail - skip, fail, skip);

	return fail ? 1 : 0;
}
#endif /* HAVE_STRUCT_IP_MREQN */
