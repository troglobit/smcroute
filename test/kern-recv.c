/* Unit test of kern_recv() and kern_drain(), the receive path of the
 * mrouted sockets
 *
 * kern_recv() reads one packet and never blocks.  kern_drain() hands
 * the queued packets to a callback, at most @max per call, skipping
 * truncated ones.  The test is linked with -Wl,--wrap=recvmsg and
 * counts the reads, so each kern_drain() case states how many
 * recvmsg() calls one wakeup of the event loop costs: n + 1 for n
 * queued packets, and never more than @max under a flood.
 *
 * The kernel is the oracle, no mocking.  The test creates the same
 * kind of raw sockets as kern_mroute_init() and kern_mroute6_init() --
 * raw IGMP with IP_PKTINFO, raw ICMPv6 with IPV6_RECVPKTINFO and
 * IPV6_RECVHOPLIMIT -- and queues packets on them from a second raw
 * socket over loopback.  Raw sockets receive by protocol, not by
 * address, so unicast to 127.0.0.1 and ::1 takes the same receive path.
 *
 * Each queued packet carries a marker and a sequence number.  The
 * drain callback checks that it gets every short packet once, in
 * order, never an oversized one, with the loopback ifindex and, for
 * IPv6, the ::1 source.
 *
 * The cases run in sequence on purpose, what one case leaves queued
 * the next one reads.  Run as root in its own network namespace, like
 * the test suite does:
 *
 *   unshare -mrun --map-auto ./kern-recv
 */
#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include "conf.h"			/* conf_vrfy */
#include "kern.h"
#include "log.h"			/* log_level */

/* log_level and log_message are defined in log.c, which the test
 * links in; conf_vrfy is defined in smcrouted.c in the daemon */
int conf_vrfy = 0;

#define NELEMS(a)  (sizeof(a) / sizeof((a)[0]))
#define SHORT      8		/* payload of a packet that fits */
#define BIG        300		/* payload of one that does not */
#define BUF_LEN    64		/* kern_drain() buffer: IPv4 header + SHORT fits */
#define IP4_HDR    20		/* an IPv4 read starts with the IP header */
#define MARK_SHORT 0xa1
#define MARK_BIG   0xb2

static int lo;				/* ifindex of loopback */
static int r4 = -1, s4 = -1;		/* receiver and sender sockets */
static int r6 = -1, s6 = -1;
static int reads, blocking;		/* recvmsg() calls, without MSG_DONTWAIT */
static unsigned seq_tx[2], seq_rx[2];	/* per family: queued, handed over */
static int handled, bad;		/* callback calls, wrong packets */

struct recv_case {
	const char *description;
	int         family;
	int         queue;		/* payload bytes to queue, < 0 none */
	size_t      len;		/* buffer length for kern_recv() */
	struct {
		ssize_t rc;
		int     err;		/* errno when rc is -1 */
		int     hlim;		/* rx.hlim, 0 to not check */
	} expected;
};

static struct recv_case rc_tc[] = {
	{ "empty socket: EAGAIN at once, never blocks",
	  AF_INET,  -1,    BUF_LEN, { -1, EAGAIN, 0 } },
	{ "short packet: IPv4 header included, ifindex of lo",
	  AF_INET,  SHORT, BUF_LEN, { IP4_HDR + SHORT, 0, 0 } },
	{ "empty payload: a bare IPv4 header is a valid read",
	  AF_INET,  0,     BUF_LEN, { IP4_HDR, 0, 0 } },
	{ "oversized packet: EMSGSIZE, never truncated data",
	  AF_INET,  BIG,   BUF_LEN, { -1, EMSGSIZE, 0 } },
	{ "after EMSGSIZE: the packet was discarded, EAGAIN",
	  AF_INET,  -1,    BUF_LEN, { -1, EAGAIN, 0 } },
	{ "buffer exactly the packet size: not truncated",
	  AF_INET,  SHORT, IP4_HDR + SHORT, { IP4_HDR + SHORT, 0, 0 } },
	{ "buffer one byte short: EMSGSIZE",
	  AF_INET,  SHORT, IP4_HDR + SHORT - 1, { -1, EMSGSIZE, 0 } },
#ifdef HAVE_IPV6_MULTICAST_HOST
	{ "IPv6 empty socket: EAGAIN at once, never blocks",
	  AF_INET6, -1,    BUF_LEN, { -1, EAGAIN, 0 } },
	{ "IPv6 short packet: payload only, src ::1, hop limit 64",
	  AF_INET6, SHORT, BUF_LEN, { SHORT, 0, 64 } },
	{ "IPv6 oversized packet: EMSGSIZE",
	  AF_INET6, BIG,   BUF_LEN, { -1, EMSGSIZE, 0 } },
	{ "IPv6 after EMSGSIZE: the packet was discarded, EAGAIN",
	  AF_INET6, -1,    BUF_LEN, { -1, EAGAIN, 0 } },
#endif
};

struct drain_case {
	const char *description;
	int         family;
	int         big;		/* oversized packets to queue first */
	int         small;		/* then short packets to queue */
	int         max;		/* max argument to kern_drain() */
	int         badfd;		/* drain descriptor -1 instead */
	struct {
		int rc;			/* packets handed over, or -1 */
		int err;		/* errno when rc is -1 */
		int reads;		/* recvmsg() calls */
	} expected;
};

static struct drain_case dr_tc[] = {
	{ "empty socket: one read, nothing handled",
	  AF_INET,  0,  0, KERN_DRAIN_MAX, 0, {  0, 0, 1 } },
	{ "one packet: handled, second read finds the socket empty",
	  AF_INET,  0,  1, KERN_DRAIN_MAX, 0, {  1, 0, 2 } },
	{ "burst of five: all handled in one wakeup, six reads",
	  AF_INET,  0,  5, KERN_DRAIN_MAX, 0, {  5, 0, 6 } },
	{ "burst of exactly max: max reads, the empty check is left out",
	  AF_INET,  0, KERN_DRAIN_MAX, KERN_DRAIN_MAX, 0,
	  { KERN_DRAIN_MAX, 0, KERN_DRAIN_MAX } },
	{ "next wakeup after an exact max: socket empty",
	  AF_INET,  0,  0, KERN_DRAIN_MAX, 0, {  0, 0, 1 } },
	{ "flood above max: stops at max, the event loop gets a turn",
	  AF_INET,  0, KERN_DRAIN_MAX + 8, KERN_DRAIN_MAX, 0,
	  { KERN_DRAIN_MAX, 0, KERN_DRAIN_MAX } },
	{ "next wakeup: the rest of the flood, in order",
	  AF_INET,  0,  0, KERN_DRAIN_MAX, 0, {  8, 0, 9 } },
	{ "max 1, three queued: one handled",
	  AF_INET,  0,  3, 1, 0,               {  1, 0, 1 } },
	{ "next wakeup: the other two",
	  AF_INET,  0,  0, KERN_DRAIN_MAX, 0, {  2, 0, 3 } },
	{ "max 0: boundary, no read at all",
	  AF_INET,  0,  1, 0, 0,               {  0, 0, 0 } },
	{ "next wakeup: the packet max 0 left",
	  AF_INET,  0,  0, KERN_DRAIN_MAX, 0, {  1, 0, 2 } },
	{ "oversized then short: oversized skipped, short handled",
	  AF_INET,  1,  1, KERN_DRAIN_MAX, 0, {  1, 0, 3 } },
	{ "oversized only: skipped, nothing handled, no error",
	  AF_INET,  1,  0, KERN_DRAIN_MAX, 0, {  0, 0, 2 } },
	{ "flood of oversized above max: skipping is bounded too",
	  AF_INET, KERN_DRAIN_MAX + 8, 0, KERN_DRAIN_MAX, 0,
	  {  0, 0, KERN_DRAIN_MAX } },
	{ "next wakeup: the rest of the oversized flood",
	  AF_INET,  0,  0, KERN_DRAIN_MAX, 0, {  0, 0, 9 } },
	{ "read error: -1 with errno, nothing handled",
	  AF_INET,  0,  0, KERN_DRAIN_MAX, 1, { -1, EBADF, 1 } },
#ifdef HAVE_IPV6_MULTICAST_HOST
	{ "IPv6 empty socket: one read, nothing handled",
	  AF_INET6, 0,  0, KERN_DRAIN_MAX, 0, {  0, 0, 1 } },
	{ "IPv6 burst of five: all handled in one wakeup",
	  AF_INET6, 0,  5, KERN_DRAIN_MAX, 0, {  5, 0, 6 } },
	{ "IPv6 oversized then short: oversized skipped",
	  AF_INET6, 1,  1, KERN_DRAIN_MAX, 0, {  1, 0, 3 } },
	{ "IPv6 flood above max: stops at max",
	  AF_INET6, 0, KERN_DRAIN_MAX + 8, KERN_DRAIN_MAX, 0,
	  { KERN_DRAIN_MAX, 0, KERN_DRAIN_MAX } },
	{ "IPv6 next wakeup: the rest of the flood",
	  AF_INET6, 0,  0, KERN_DRAIN_MAX, 0, {  8, 0, 9 } },
#endif
};

/* kern.c is linked with -Wl,--wrap=recvmsg: count the reads, and the
 * ones that could block */
ssize_t __real_recvmsg(int sd, struct msghdr *msg, int flags);
ssize_t __wrap_recvmsg(int sd, struct msghdr *msg, int flags)
{
	reads++;
	if (!(flags & MSG_DONTWAIT))
		blocking++;

	return __real_recvmsg(sd, msg, flags);
}

static int fam(int family)
{
	return family == AF_INET6;
}

/* The drain callback: every short packet once, in order, from lo */
static void on_packet(void *buf, int len, struct kern_rx *rx)
{
	int family = rx->src.ss_family == AF_INET6 ? AF_INET6 : AF_INET;
	unsigned char *p = (unsigned char *)buf + (family == AF_INET ? IP4_HDR : 0);
	unsigned seq;

	handled++;
	if (len != (family == AF_INET ? IP4_HDR : 0) + SHORT || p[0] != MARK_SHORT) {
		bad++;
		return;
	}
	seq = p[4] << 8 | p[5];
	if (seq != (seq_rx[fam(family)]++ & 0xffff) || rx->ifindex != lo)
		bad++;
	if (family == AF_INET6) {
		struct in6_addr loop6 = IN6ADDR_LOOPBACK_INIT;

		if (memcmp(&((struct sockaddr_in6 *)&rx->src)->sin6_addr, &loop6, sizeof(loop6)))
			bad++;
	}
}

/* Queue @num packets of @len payload bytes on the receiver of @family */
static int queue(int family, int num, int len)
{
	unsigned char payload[BIG] = { len == SHORT ? MARK_SHORT : MARK_BIG };
	struct sockaddr_in6 to6 = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
	struct sockaddr_in to4 = { .sin_family = AF_INET };
	struct pollfd pfd = { .fd = family == AF_INET6 ? r6 : r4, .events = POLLIN };

	to4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	for (int i = 0; i < num; i++) {
		if (len == SHORT) {
			unsigned seq = seq_tx[fam(family)]++;

			payload[4] = seq >> 8;		/* bytes 2-3 are the ICMPv6 checksum */
			payload[5] = seq & 0xff;
		}
		if (family == AF_INET6) {
			if (sendto(s6, payload, len, 0, (struct sockaddr *)&to6, sizeof(to6)) != len)
				return -1;
		} else if (sendto(s4, payload, len, 0, (struct sockaddr *)&to4, sizeof(to4)) != len) {
			return -1;
		}
	}
	if (num)
		poll(&pfd, 1, 100);	/* loopback delivery is synchronous */

	return 0;
}

static int run_recv(int num, const struct recv_case *t)
{
	unsigned char buf[BIG + 64];
	struct kern_rx rx = { 0 };
	ssize_t rc;
	int err, ok;

	if (t->queue >= 0 && queue(t->family, 1, t->queue)) {
		printf("FAIL %2d: %s\n          sendto: %s\n", num, t->description, strerror(errno));
		return 1;
	}
	if (t->queue == SHORT)
		seq_rx[fam(t->family)]++;	/* read here, not by on_packet() */

	errno = 0;
	rc  = kern_recv(t->family == AF_INET6 ? r6 : r4, buf, t->len, &rx);
	err = rc < 0 ? errno : 0;

	ok = rc == t->expected.rc && err == t->expected.err;
	if (ok && rc >= 0 && t->queue > 0)
		ok = rx.ifindex == lo && buf[t->family == AF_INET ? IP4_HDR : 0] == MARK_SHORT;
	if (ok && t->expected.hlim)
		ok = rx.hlim == t->expected.hlim;
	if (ok && rc >= 0 && t->family == AF_INET6)
		ok = rx.src.ss_family == AF_INET6;

	if (ok) {
		printf("PASS %2d: %s\n", num, t->description);
		return 0;
	}
	printf("FAIL %2d: %s\n", num, t->description);
	printf("          expected rc %zd errno %d (%s) hlim %d\n", t->expected.rc,
	       t->expected.err, strerror(t->expected.err), t->expected.hlim);
	printf("          got      rc %zd errno %d (%s) hlim %d ifindex %d\n", rc, err,
	       strerror(err), rx.hlim, rx.ifindex);

	return 1;
}

static int run_drain(int num, const struct drain_case *t)
{
	unsigned char buf[BUF_LEN];
	int sd = t->family == AF_INET6 ? r6 : r4;
	int rc, err;

	if (queue(t->family, t->big, BIG) || queue(t->family, t->small, SHORT)) {
		printf("FAIL %2d: %s\n          sendto: %s\n", num, t->description, strerror(errno));
		return 1;
	}

	reads = handled = bad = 0;
	errno = 0;
	rc  = kern_drain(t->badfd ? -1 : sd, buf, sizeof(buf), t->max, on_packet);
	err = rc < 0 ? errno : 0;

	if (rc == t->expected.rc && err == t->expected.err && reads == t->expected.reads &&
	    handled == (rc < 0 ? 0 : rc) && !bad) {
		printf("PASS %2d: %s\n", num, t->description);
		return 0;
	}
	printf("FAIL %2d: %s\n", num, t->description);
	printf("          expected rc %d errno %d (%s) reads %d\n", t->expected.rc,
	       t->expected.err, strerror(t->expected.err), t->expected.reads);
	printf("          got      rc %d errno %d (%s) reads %d, handled %d, bad %d\n",
	       rc, err, strerror(err), reads, handled, bad);

	return 1;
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

int main(void)
{
	int on = 1, num = 0, fail = 0, skip = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);	/* keep the output of a killed run */
	alarm(30);			/* a read that blocks fails the test */

	lo = if_nametoindex("lo");
	if (!lo || lo_up()) {
		fprintf(stderr, "No loopback interface: %s\n", strerror(errno));
		return 77;
	}

	r4 = socket(AF_INET, SOCK_RAW, IPPROTO_IGMP);
	if (r4 < 0) {
		if (errno == EPERM || errno == EACCES) {
			puts("SKIP: needs root, e.g. unshare -mrun --map-auto");
			return 77;
		}
		fprintf(stderr, "socket(): %s\n", strerror(errno));
		return 1;
	}
	s4 = socket(AF_INET, SOCK_RAW, IPPROTO_IGMP);
	if (s4 < 0 || setsockopt(r4, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on))) {
		fprintf(stderr, "IPv4 sockets: %s\n", strerror(errno));
		return 1;
	}

#ifdef HAVE_IPV6_MULTICAST_HOST
	r6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	s6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	if (r6 < 0 || s6 < 0 ||
	    setsockopt(r6, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) ||
	    setsockopt(r6, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on))) {
		printf("No IPv6 raw sockets (%s), skipping IPv6 cases\n", strerror(errno));
		r6 = -1;
	}
#endif

	printf("kern-recv: lo ifindex %d, %zu cases\n", lo, NELEMS(rc_tc) + NELEMS(dr_tc));
	for (size_t i = 0; i < NELEMS(rc_tc); i++, num++) {
		if (rc_tc[i].family == AF_INET6 && r6 < 0) {
			printf("SKIP %2d: %s\n", num + 1, rc_tc[i].description);
			skip++;
			continue;
		}
		fail += run_recv(num + 1, &rc_tc[i]);
	}
	for (size_t i = 0; i < NELEMS(dr_tc); i++, num++) {
		if (dr_tc[i].family == AF_INET6 && r6 < 0) {
			printf("SKIP %2d: %s\n", num + 1, dr_tc[i].description);
			skip++;
			continue;
		}
		fail += run_drain(num + 1, &dr_tc[i]);
	}
	if (blocking) {
		printf("FAIL: %d recvmsg() calls without MSG_DONTWAIT\n", blocking);
		fail++;
	}

	printf("%d cases: %d passed, %d failed, %d skipped\n", num, num - fail - skip, fail, skip);

	return fail ? 1 : 0;
}
