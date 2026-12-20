/* Unit test of the egress interface cache in kern_send()
 *
 * Verifies, table driven, that the IP_MULTICAST_IF, resp.
 * IPV6_MULTICAST_IF, socket option is skipped only when the cached
 * egress interface matches, that a failed setsockopt() does not
 * update the cache, and that the cache is reset when the raw socket
 * is (re)created.
 *
 * The kernel is the oracle, no mocking: it rejects setsockopt() for
 * a missing ifindex (EADDRNOTAVAIL, resp. ENODEV for IPv6) and, in
 * the fresh network namespace this test runs in, a sendto() with
 * the default egress (ifindex 0) fails with ENETUNREACH because no
 * interface has a multicast route.  That makes the cache observable:
 *
 *   rc 0                   both setsockopt() and sendto() succeeded
 *   errno EADDRNOTAVAIL/   setsockopt() was called and rejected by
 *   ENODEV                 the kernel, sendto() was never reached
 *   errno ENETUNREACH      setsockopt() succeeded, sendto() failed
 *
 * The cases run in sequence on purpose, the cache carries over from
 * one case to the next; that is what makes cache hits, a stale cache
 * after a failed setsockopt(), and the reset on socket recreation
 * observable.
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

#define LO_IF  -1			/* runtime ifindex of loopback */

struct testcase {
	const char *desc;	/* what the case verifies */
	int         family;	/* AF_INET or AF_INET6 */
	int         ifindex;	/* egress ifindex handed to kern_send() */
	int         reinit;	/* recreate the raw socket first */
	int         exp_rc;	/* expected kern_send() return code */
	int         exp_errno;	/* expected errno, 0 to not check */
};

static int lo;				/* ifindex of loopback */
static int total, passed;

static struct testcase tc[] = {
	{ "cold cache: first send must set egress iface (miss)",
	  AF_INET, LO_IF, 0,  0, 0 },

	{ "same ifindex again: cache hit, egress already set",
	  AF_INET, LO_IF, 0,  0, 0 },

	{ "ifindex 0: kernel default egress, no route in this netns",
	  AF_INET,    0, 0, -1, ENETUNREACH },

	{ "back to lo: cache was updated by the miss, egress re-set",
	  AF_INET, LO_IF, 0,  0, 0 },

	{ "nonexistent ifindex: kernel rejects setsockopt()",
	  AF_INET, 999999, 0, -1, EADDRNOTAVAIL },

	{ "same nonexistent ifindex: failed setsockopt() left cache alone",
	  AF_INET, 999999, 0, -1, EADDRNOTAVAIL },

	{ "valid send after failures: cache still holds lo",
	  AF_INET, LO_IF, 0,  0, 0 },

	{ "INT_MAX ifindex: boundary, kernel rejects setsockopt()",
	  AF_INET, INT_MAX, 0, -1, EADDRNOTAVAIL },

	{ "after re-init: cache reset, fresh socket defaults to ifindex 0",
	  AF_INET, LO_IF, 1,  0, 0 },

#ifdef HAVE_IPV6_MULTICAST_HOST
	{ "IPv6 cold cache: miss sets egress, no route on lo for sendto()",
	  AF_INET6, LO_IF, 0, -1, ENETUNREACH },

	{ "IPv6 same ifindex: cache hit, outcome unchanged",
	  AF_INET6, LO_IF, 0, -1, ENETUNREACH },

	{ "IPv6 nonexistent ifindex: kernel rejects setsockopt()",
	  AF_INET6, 999999, 0, -1, ENODEV },

	{ "IPv6 same nonexistent ifindex: failed setsockopt() left cache alone",
	  AF_INET6, 999999, 0, -1, ENODEV },

	{ "IPv6 INT_MAX ifindex: boundary, kernel rejects setsockopt()",
	  AF_INET6, INT_MAX, 0, -1, ENODEV },
#endif
};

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

static int run_case(struct testcase *t)
{
	inet_addr_t src, dst;
	struct iface iface = { 0 };
	unsigned char buf[8] = { 0x1f, 0, 0, 0, 0, 0, 0, 0 };
	int ifindex = t->ifindex == LO_IF ? lo : t->ifindex;
	int rc, num = ++total;

	if (t->reinit) {
		if (t->family == AF_INET6) {
			kern_mroute6_exit();
			if (kern_mroute6_init(0, NULL, NULL)) {
				printf("FAIL %2d: re-init: %s\n", num, strerror(errno));
				return 1;
			}
		} else {
			kern_mroute_exit();
			if (kern_mroute_init(0, NULL, NULL)) {
				printf("FAIL %2d: re-init: %s\n", num, strerror(errno));
				return 1;
			}
		}
	}

	iface.ifindex = ifindex;
	if (t->family == AF_INET6) {
		inet_str2addr("::1", &src);
		inet_str2addr("ff02::6a", &dst);
	} else {
		inet_str2addr("127.0.0.1", &src);
		inet_str2addr("224.0.0.106", &dst);
	}

	errno = 0;
	rc = kern_send(&iface, &src, &dst, buf, sizeof(buf));
	if (rc == t->exp_rc && (rc != -1 || !t->exp_errno || errno == t->exp_errno)) {
		printf("PASS %2d: %s\n", num, t->desc);
		passed++;

		return 0;
	}

	printf("FAIL %2d: %s\n", num, t->desc);
	printf("          expected rc %d errno %d, got rc %d errno %d (%s)\n",
	       t->exp_rc, t->exp_errno, rc, errno, errno ? strerror(errno) : "Success");

	return 1;
}

int main(void)
{
	int fail = 0;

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
		fprintf(stderr, "No IPv6 multicast routing: %s\n", strerror(errno));
#endif

	printf("kern-egress: lo ifindex %d, %zu cases\n", lo, sizeof(tc) / sizeof(tc[0]));
	for (size_t i = 0; i < sizeof(tc) / sizeof(tc[0]); i++)
		fail += run_case(&tc[i]);

	kern_mroute_exit();
#ifdef HAVE_IPV6_MULTICAST_HOST
	kern_mroute6_exit();
#endif

	printf("%d/%d cases passed\n", passed, total);

	return fail ? 1 : 0;
}
#endif /* HAVE_STRUCT_IP_MREQN */
