EXTRA_DIST         = adv.sh basic.sh batch.sh bridge.sh busy.sh contin.sh deps.sh drop.sh dyn.sh expire.sh filter.sh freebsd.sh gre.sh ipv6.sh
EXTRA_DIST        += include.sh ipc.sh isolated.sh join.sh joinlen.sh json.sh lib.sh
EXTRA_DIST        += leave.sh limit.sh lost.sh multi.sh mem.sh mrcache.sh mrdisc.sh overlap.sh pending.sh
EXTRA_DIST        += poison.sh proxy.sh proxyq.sh querier.sh reload.sh reload6.sh timers.sh topo.sh upstream.sh vlan.sh vrfy.sh wrongvif.sh
CLEANFILES         = *~ *.trs *.log
check_SCRIPTS      = check-deps
check_PROGRAMS     = mrthold
TEST_EXTENSIONS    = .sh
TESTS_ENVIRONMENT  = unshare -mrun --map-auto
if USE_PROXY
PROXY              = 1
endif
AM_TESTS_ENVIRONMENT = PROXY=$(PROXY); export PROXY;

TESTS              = expire.sh
TESTS             += adv.sh
TESTS             += basic.sh
TESTS             += batch.sh
TESTS             += bridge.sh
TESTS             += busy.sh
TESTS             += contin.sh
TESTS             += drop.sh
TESTS             += dyn.sh
TESTS             += gre.sh
TESTS             += include.sh
TESTS             += ipc.sh
TESTS             += ipv6.sh
TESTS             += isolated.sh
TESTS             += join.sh
TESTS             += joinlen.sh
TESTS             += json.sh
TESTS             += leave.sh
TESTS             += lost.sh
TESTS             += mem.sh
TESTS             += mrcache.sh
if USE_MRDISC
TESTS             += mrdisc.sh
endif
TESTS             += multi.sh
TESTS             += overlap.sh
TESTS             += pending.sh
TESTS             += poison.sh
if USE_PROXY
TESTS             += filter.sh
TESTS             += limit.sh
TESTS             += proxy.sh
TESTS             += proxyq.sh
TESTS             += querier.sh
endif
TESTS             += reload.sh
TESTS             += reload6.sh
if USE_PROXY
TESTS             += timers.sh
TESTS             += topo.sh
TESTS             += upstream.sh
endif
TESTS             += vlan.sh
TESTS             += vrfy.sh
TESTS             += wrongvif.sh

# Fail early, with a hint, if the tools the tests need are missing
.PHONY: check-deps
check-deps:
	@$(srcdir)/deps.sh
