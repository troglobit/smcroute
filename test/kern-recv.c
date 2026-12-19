#include "config.h"
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "kern.h"

int main(void)
{
	static const struct {
		const char *description;
		size_t len;
		size_t capacity;
		ssize_t expected;
	} cases[] = {
		{ "exact fit",         4,    4,               4 },
		{ "truncated",         5,    4,              -1 },
		{ "after truncation",  2,    4,               2 },
		{ "jumbo frame",    9000,    KERN_PACKET_MAX, 9000 },
	};
	static char buf[KERN_PACKET_MAX];
	char data[9000];
	int fd[2];
	int sockbuf = sizeof(data) * 2;

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fd) ||
	    setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &sockbuf, sizeof(sockbuf)) ||
	    setsockopt(fd[1], SOL_SOCKET, SO_RCVBUF, &sockbuf, sizeof(sockbuf))) {
		perror("datagram socket setup");
		return 1;
	}

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct kern_rx rx;
		ssize_t size;

		memset(data, 'a' + i, cases[i].len);
		if (send(fd[0], data, cases[i].len, 0) != (ssize_t)cases[i].len) {
			perror(cases[i].description);
			return 1;
		}
		size = kern_recv(fd[1], buf, cases[i].capacity, &rx);
		if (size != cases[i].expected || (size < 0 && errno != EMSGSIZE) ||
		    (size >= 0 && memcmp(buf, data, size))) {
			fprintf(stderr, "Failed receive: %s\n", cases[i].description);
			return 1;
		}
	}

	close(fd[0]);
	close(fd[1]);
	return 0;
}
