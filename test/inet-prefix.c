/* Unit test of the prefix parser and the range iterator in inet.c */
#include "inet.h"
#include <stdio.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "%s failed\n", #expr); return 1; } } while (0)

int main(void)
{
	struct inet_iter iter;
	inet_addr_t addr, net;
	int len;

	CHECK(inet_parse_prefix("192.0.2.1", &addr, &len) == 0 && len == 32);
	CHECK(inet_parse_prefix("192.0.2.1/0", &addr, &len) == 0 && len == 0);
	CHECK(inet_parse_prefix("192.0.2.1/65568", &addr, &len) != 0);
	CHECK(inet_parse_prefix("192.0.2.1/", &addr, &len) != 0);
	CHECK(inet_parse_prefix("192.0.2.1/3x", &addr, &len) != 0);
	CHECK(inet_parse_prefix("192.0.2.1/16", &addr, &len) == 0 && len == 16);
	CHECK(inet_prefix_count(32, len) == 65536);
	CHECK(inet_netaddr(&addr, 0, &net) == -1 && errno == EINVAL);
	CHECK(inet_iter_init(&iter, &addr, 15) == ERANGE);
	CHECK(inet_iter_init(&iter, &addr, len) == 0);
	for (int i = 0; i < 65536; i++)
		CHECK(inet_iterator(&iter, &net));
	CHECK(!inet_iterator(&iter, &net));
	CHECK(!inet_iterator(&iter, &net));
#ifdef HAVE_IPV6_MULTICAST_HOST
	CHECK(inet_prefix_count(128, 112) == 65536);
	CHECK(inet_prefix_count(128, 1) > 65536);
#endif
	return 0;
}
