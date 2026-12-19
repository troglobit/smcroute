#include "config.h"
#include <net/if.h>
#include <stdio.h>
#include <unistd.h>
#include "kern.h"

int main(void)
{
	struct kern_rx rx;
	char buf[4];
	int fd[2];

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fd) < 0 ||
	    send(fd[0], "size", 4, 0) != 4 ||
	    kern_recv(fd[1], buf, sizeof(buf), &rx) != 4 || memcmp(buf, "size", 4)) {
		fprintf(stderr, "Exact-fit datagram failed\n");
		return 1;
	}

	if (send(fd[0], "large", 5, 0) != 5 ||
	    kern_recv(fd[1], buf, sizeof(buf), &rx) != -1 || errno != EMSGSIZE) {
		fprintf(stderr, "Expected EMSGSIZE\n");
		return 1;
	}

	if (send(fd[0], "ok", 2, 0) != 2 ||
	    kern_recv(fd[1], buf, sizeof(buf), &rx) != 2 || memcmp(buf, "ok", 2)) {
		fprintf(stderr, "Datagram after truncation failed\n");
		return 1;
	}

	close(fd[0]);
	close(fd[1]);
	return 0;
}
