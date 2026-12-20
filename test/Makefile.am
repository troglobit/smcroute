AUTOMAKE_OPTIONS   = subdir-objects
EXTRA_DIST         = address-family.sh adv.sh basic.sh batch.sh bridge.sh busy.sh contin.sh deps.sh drop.sh dyn.sh expire.sh filter.sh freebsd.sh gre.sh ipv6.sh
EXTRA_DIST        += include.sh ipc.sh isolated.sh join.sh join-fail.sh joinlen.sh json.sh lib.sh
EXTRA_DIST        += leave.sh limit.sh lost.sh mem.sh membership-range.sh multi.sh mrcache.sh mrdisc.sh overlap.sh pending.sh
EXTRA_DIST        += poison.sh proxy.sh proxy4.sh protocol.sh proxyq.sh querier.sh reload.sh reload6.sh rundir.sh script.sh timers.sh topo.sh upstream.sh vlan.sh vrfy.sh wrongvif.sh
EXTRA_DIST        += batch-client.sh
CLEANFILES         = *~ *.trs *.log
check_SCRIPTS      = check-deps
check_PROGRAMS     = inet-prefix mrthold kern-egress kern-recv
inet_prefix_SOURCES  = inet-prefix.c ../src/inet.c
inet_prefix_CPPFLAGS = -I$(top_srcdir)/src
kern_egress_SOURCES  = kern-egress.c ../src/kern.c ../src/log.c ../src/socket.c ../src/inet.c
kern_egress_CPPFLAGS = -I$(top_srcdir)/src
kern_egress_LDFLAGS  = -Wl,--wrap=setsockopt
kern_recv_SOURCES    = kern-recv.c ../src/kern.c ../src/log.c ../src/socket.c ../src/inet.c
kern_recv_CPPFLAGS   = -I$(top_srcdir)/src
kern_recv_LDFLAGS    = -Wl,--wrap=recvmsg
TEST_EXTENSIONS    = .sh
TESTS_ENVIRONMENT  = unshare -mrun --map-auto
if USE_PROXY
PROXY              = 1
endif
AM_TESTS_ENVIRONMENT = PROXY=$(PROXY); export PROXY;

TESTS              = inet-prefix
TESTS             += kern-egress
TESTS             += kern-recv
TESTS             += adv.sh
TESTS             += basic.sh
TESTS             += batch-client.sh
TESTS             += bridge.sh
TESTS             += contin.sh
TESTS             += drop.sh
TESTS             += gre.sh
TESTS             += ipc.sh
TESTS             += isolated.sh
TESTS             += join-fail.sh
TESTS             += json.sh
TESTS             += lost.sh
TESTS             += mem.sh
TESTS             += membership-range.sh
TESTS             += multi.sh
TESTS             += overlap.sh
TESTS             += pending.sh
TESTS             += reload.sh
TESTS             += rundir.sh
TESTS             += script.sh
TESTS             += vlan.sh
TESTS             += vrfy.sh
TESTS             += wrongvif.sh

# These verify IPv6 as well as IPv4
if USE_IPV6
TESTS             += address-family.sh
TESTS             += batch.sh
TESTS             += busy.sh
TESTS             += dyn.sh
TESTS             += expire.sh
TESTS             += include.sh
TESTS             += ipv6.sh
TESTS             += join.sh
TESTS             += joinlen.sh
TESTS             += mrcache.sh
TESTS             += poison.sh
TESTS             += reload6.sh
if USE_MRDISC
TESTS             += mrdisc.sh
endif
endif

if USE_PROXY
TESTS             += leave.sh
TESTS             += limit.sh
TESTS             += proxy4.sh
TESTS             += topo.sh
if USE_IPV6
TESTS             += filter.sh
TESTS             += proxy.sh
TESTS             += protocol.sh
TESTS             += proxyq.sh
TESTS             += querier.sh
TESTS             += timers.sh
TESTS             += upstream.sh
endif
endif

# Fail early, with a hint, if the tools the tests need are missing
.PHONY: check-deps
check-deps:
	@$(srcdir)/deps.sh
