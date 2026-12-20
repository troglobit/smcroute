/* Unit test of kern_recv(), the flags parameter of PR "kern: drain
 * mrouted sockets on wakeup" in particular
 *
 * The NOCACHE handlers in mroute.c drain the raw socket with
 * kern_recv(sd, buf, len, MSG_DONTWAIT, &rx) until it returns EAGAIN,
 * so the contract this test pins down is:
 *
 *   empty queue + MSG_DONTWAIT   -1 and EAGAIN, not a block
 *   truncated datagram          -1 and EMSGSIZE, datagram discarded
 *   queued datagrams             returned one per call, FIFO order
 *   flags 0                      blocking, like before the change
 *
 * The kernel is the oracle, no mocking.  The test creates the same
 * kind of raw sockets kern_mroute_init(), resp. kern_mroute6_init(),
 * create for the daemon -- raw IGMP, resp. raw ICMPv6, with
 * IP_PKTINFO, resp. IPV6_RECVPKTINFO, enabled for the ingress
 * interface ancillary data -- and injects datagrams into them with a
 * second raw socket over loopback.  Unicast 127.0.0.1, resp. ::1, is
 * used because a fresh network namespace has no multicast route: raw
 * sockets receive by protocol, not by address, so this exercises the
 * same receive path, including MSG_TRUNC and the cmsg parsing.
 *
 * The IPv4 read includes the 20 byte IP header the kernel prepends,
 * the IPv6 read is the payload only, and for IPv6 the source address
 * is picked up from the socket address.  Those contracts are part of
 * the test: kern_recv() feeds mrdisc, IGMP and MLD parsing.
 *
 * The cases run in sequence on purpose, the socket queues carry over
 * from one case to the next.  Run as root in its own network
 * namespace, like the test suite does:
 *
 *   unshare -mrun --map-auto ./kern-recv
 */
#include "config.h"

#include <errno.h>
#include <signal.h>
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

#define PAYLOAD_MAX 300
#define RBUF_MAX    512
#define IP4_HDR     20		/* read of a v4 datagram starts with this */

static int lo;				/* ifindex of loopback */
static int r4 = -1, s4 = -1;              /* receiver and sender sockets */
static int r6 = -1, s6 = -1;
static int total, passed, skipped;

struct testcase {
	const char *desc;	/* what the case verifies */
	int         family;	/* AF_INET or AF_INET6 */
	int         flags;	/* flags argument to kern_recv() */
	int         send_len;	/* payload bytes to queue, < 0 = none */
	int         sends;	/* number of datagrams to queue */
	int         len;	/* buffer length for kern_recv() */
	ssize_t     exp_rc;	/* expected return code */
	int         exp_errno;	/* expected errno, 0 to not check */
	int         mark;	/* expected payload ordinal, < 0 to skip */
	int         ifindex;	/* expected rx.ifindex, 0 to skip */
	int         badfd;	/* read from descriptor -1 */
};

static struct testcase tc[] = {
	/* --- IPv4: raw IGMP socket, reads include the IP header --- */

	{ "empty queue, MSG_DONTWAIT: EAGAIN, not a block",
	  AF_INET, MSG_DONTWAIT, -1, 0, RBUF_MAX, -1, EAGAIN, -1, 0, 0 },

	{ "empty queue, flags 0: read blocks until interrupted",
	  AF_INET, 0, -1, 0, RBUF_MAX, -1, EINTR, -1, 0, 0 },

	{ "one datagram queued: read returns it, IP header included",
	  AF_INET, MSG_DONTWAIT, 8, 1, RBUF_MAX, IP4_HDR + 8, 0, 1, 1, 0 },

	{ "queue drained: EAGAIN until a new datagram arrives",
	  AF_INET, MSG_DONTWAIT, -1, 0, RBUF_MAX, -1, EAGAIN, -1, 0, 0 },

	{ "two datagrams queued: first read returns the first",
	  AF_INET, MSG_DONTWAIT, 8, 2, RBUF_MAX, IP4_HDR + 8, 0, 1, 1, 0 },

	{ "second read returns the second, FIFO order",
	  AF_INET, MSG_DONTWAIT, -1, 0, RBUF_MAX, IP4_HDR + 8, 0, 2, 1, 0 },

	{ "drained after two reads: EAGAIN, one wakeup per batch",
	  AF_INET, MSG_DONTWAIT, -1, 0, RBUF_MAX, -1, EAGAIN, -1, 0, 0 },

	{ "oversized datagram, small buffer: EMSGSIZE, not truncated data",
	  AF_INET, MSG_DONTWAIT, PAYLOAD_MAX, 1, 64, -1, EMSGSIZE, -1, 0, 0 },

	{ "after truncated read: datagram was discarded, EAGAIN",
	  AF_INET, MSG_DONTWAIT, -1, 0, RBUF_MAX, -1, EAGAIN, -1, 0, 0 },

	{ "zero length payload: bare IP header is a valid read",
	  AF_INET, MSG_DONTWAIT, 0, 1, RBUF_MAX, IP4_HDR, 0, -1, 0, 0 },

	{ "flags 0 with data available: blocking read returns at once",
	  AF_INET, 0, 8, 1, RBUF_MAX, IP4_HDR + 8, 0, 1, 1, 0 },

	{ "invalid descriptor: EBADF",
	  AF_INET, MSG_DONTWAIT, -1, 0, RBUF_MAX, -1, EBADF, -1, 0, 1 },

	/* --- IPv6: raw ICMPv6 socket, reads are payload only --- */

	{ "IPv6 empty queue, MSG_DONTWAIT: EAGAIN, not a block",
	  AF_INET6, MSG_DONTWAIT, -1, 0, RBUF_MAX, -1, EAGAIN, -1, 0, 0 },

	{ "IPv6 empty queue, flags 0: read blocks until interrupted",
	  AF_INET6, 0, -1, 0, RBUF_MAX, -1, EINTR, -1, 0, 0 },

	{ "IPv6 one datagram: payload only, no IPv6 header, src from sender",
	  AF_INET6, MSG_DONTWAIT, 8, 1, RBUF_MAX, 8, 0, 1, 1, 0 },

	{ "IPv6 two datagrams: first read returns the first",
	  AF_INET6, MSG_DONTWAIT, 8, 2, RBUF_MAX, 8, 0, 1, 1, 0 },

	{ "IPv6 second read returns the second, FIFO order",
	  AF_INET6, MSG_DONTWAIT, -1, 0, RBUF_MAX, 8, 0, 2, 1, 0 },

	{ "IPv6 drained: EAGAIN, one wakeup per batch",
	  AF_INET6, MSG_DONTWAIT, -1, 0, RBUF_MAX, -1, EAGAIN, -1, 0, 0 },

	{ "IPv6 oversized datagram, small buffer: EMSGSIZE",
	  AF_INET6, MSG_DONTWAIT, PAYLOAD_MAX, 1, 32, -1, EMSGSIZE, -1, 0, 0 },

	{ "IPv6 after truncated read: datagram was discarded, EAGAIN",
	  AF_INET6, MSG_DONTWAIT, -1, 0, RBUF_MAX, -1, EAGAIN, -1, 0, 0 },

	{ "IPv6 flags 0 with data available: read returns at once",
	  AF_INET6, 0, 8, 1, RBUF_MAX, 8, 0, 1, 1, 0 },
};

static void on_alarm(int sig)
{
	(void)sig;			/* only interrupt the read */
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

static int run_case(struct testcase *t)
{
	unsigned char payload[PAYLOAD_MAX] = { 0xa1 };
	unsigned char buf[RBUF_MAX];
	struct sockaddr_in to4 = { 0 };
	struct sockaddr_in6 to6 = { 0 };
	struct kern_rx rx;
	ssize_t rlen;
	int sd, ssd, rc, num = ++total;

	if (t->family == AF_INET6) {
		sd = r6;
		ssd = s6;
		to6.sin6_family = AF_INET6;
		to6.sin6_scope_id = lo;
		inet_pton(AF_INET6, "::1", &to6.sin6_addr);
	} else {
		sd = r4;
		ssd = s4;
		to4.sin_family = AF_INET;
		inet_pton(AF_INET, "127.0.0.1", &to4.sin_addr);
	}
	if (t->badfd)
		sd = -1;

	for (int i = 1; i <= t->sends; i++) {
		payload[1] = i;
		rc = sendto(ssd, payload, t->send_len, 0,
			    t->family == AF_INET6 ? (struct sockaddr *)&to6 : (struct sockaddr *)&to4,
			    t->family == AF_INET6 ? sizeof(to6) : sizeof(to4));
		if (rc != t->send_len) {
			printf("FAIL %2d: %s\n", num, t->desc);
			printf("          sendto: rc %d errno %d (%s)\n", rc, errno, strerror(errno));

			return 1;
		}
	}

	/* make sure injected data is queued before reading it; a read
	 * that expects EAGAIN or EINTR must not wait at all */
	if (!t->badfd && t->exp_rc >= 0) {
		struct pollfd pfd = { .fd = sd, .events = POLLIN };

		poll(&pfd, 1, 100);
	}

	/* guard the blocking rows, and hang-proof the rest: a read
	 * that blocks on SIGALRM fails the row with EINTR instead */
	alarm(t->exp_errno == EINTR ? 1 : 3);
	errno = 0;
	rlen = kern_recv(sd, buf, t->len, t->flags, &rx);
	alarm(0);

	if (rlen == t->exp_rc && (rlen != -1 || errno == t->exp_errno)) {
		int off = t->family == AF_INET6 ? 0 : IP4_HDR;
		int ok = 1;

		/* payload marker and ordinal, the kernel rewrites the
		 * ICMPv6 checksum in bytes 2-3, they are not checked */
		if (ok && t->mark >= 0)
			ok = buf[off] == 0xa1 && buf[off + 1] == t->mark;
		if (ok && t->ifindex)
			ok = rx.ifindex == t->ifindex;
		if (ok && t->family == AF_INET6 && rlen > 0) {
			struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&rx.src;
			struct in6_addr loop6;

			inet_pton(AF_INET6, "::1", &loop6);
			ok = rx.src.ss_family == AF_INET6 &&
				!memcmp(&sin6->sin6_addr, &loop6, sizeof(loop6));
		}
		if (ok) {
			printf("PASS %2d: %s\n", num, t->desc);
			passed++;

			return 0;
		}
		printf("FAIL %2d: %s\n", num, t->desc);
		printf("          payload %02x%02x ifindex %d src family %d\n",
		       buf[off], buf[off + 1], rx.ifindex, rx.src.ss_family);

		return 1;
	}

	printf("FAIL %2d: %s\n", num, t->desc);
	printf("          expected rc %ld errno %d, got rc %ld errno %d (%s)\n",
	       (long)t->exp_rc, t->exp_errno, (long)rlen, errno,
	       errno ? strerror(errno) : "Success");

	return 1;
}

int main(void)
{
	struct sigaction sa = { .sa_handler = on_alarm };
	int on = 1;
	int fail = 0;

	sigaction(SIGALRM, &sa, NULL);	/* no SA_RESTART, see EINTR rows */

	lo = if_nametoindex("lo");
	if (!lo) {
		fprintf(stderr, "No loopback interface: %s\n", strerror(errno));

		return 77;
	}
	if (lo_up()) {
		fprintf(stderr, "Cannot bring up lo: %s\n", strerror(errno));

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
	setsockopt(r4, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)); /* like kern_mroute_init() */
	s4 = socket(AF_INET, SOCK_RAW, IPPROTO_IGMP);

#ifdef HAVE_IPV6_MULTICAST_HOST
	r6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	if (r6 >= 0) {
		setsockopt(r6, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)); /* like kern_mroute6_init() */
		s6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	} else {
		fprintf(stderr, "No IPv6 in this namespace: %s\n", strerror(errno));
	}
#endif

	printf("kern-recv: lo ifindex %d, %zu cases\n", lo, sizeof(tc) / sizeof(tc[0]));
	for (size_t i = 0; i < sizeof(tc) / sizeof(tc[0]); i++) {
		if (tc[i].family == AF_INET6 && (r6 < 0 || s6 < 0)) {
			printf("SKIP %2d: %s\n", ++total, tc[i].desc);
			skipped++;
			continue;
		}
		fail += run_case(&tc[i]);
	}

	printf("%d/%d cases passed, %d skipped\n", passed, total, skipped);

	return fail ? 1 : 0;
}
