/* Holds the IPv4 or IPv6 multicast routing API, like another routing daemon */
#include <err.h>
#include <stdlib.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <linux/mroute.h>
#include <linux/mroute6.h>

int main(int argc, char *argv[])
{
	int ipv6, sd, on = 1;

	if (argc < 3)
		errx(1, "usage: mrthold 4|6 SEC");

	ipv6 = atoi(argv[1]) == 6;
	if (ipv6)
		sd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	else
		sd = socket(AF_INET, SOCK_RAW, IPPROTO_IGMP);
	if (sd < 0)
		err(1, "socket");

	if (setsockopt(sd, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP, ipv6 ? MRT6_INIT : MRT_INIT, &on, sizeof(on)))
		err(1, "MRT%s_INIT", ipv6 ? "6" : "");

	sleep(atoi(argv[2]));

	return 0;
}
