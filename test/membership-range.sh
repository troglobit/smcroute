#!/bin/sh
# Verifies the limit of 65536 source and group combinations per join,
# also for interfaces that do not exist yet, and that routes have none
# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
topo basic
ip addr add 10.0.0.1/24  dev a1
ip addr add 20.0.0.1/24  dev a2
ip -br a

conf="/tmp/$NM/conf"

verify()
{
	expected=$1
	shift
	printf '%s\n' "phyint a1 enable" "phyint a2 enable" "$@" > "$conf"
	rc=0
	../src/smcrouted -N -F "$conf" -l info || rc=$?
	[ "$rc" -eq "$expected" ] || FAIL "Expected $expected, got $rc for $*"
}

verify 0 "mgroup from a1 group 225.0.0.0/16"
verify 78 "mgroup from a1 group 225.0.0.0/15"
verify 0 "mgroup from a1 source 10.0.0.0/24 group 232.1.0.0/24"
verify 78 "mgroup from a1 source 10.0.0.0/23 group 232.1.0.0/24"
verify 78 "mgroup from future0 group 225.0.0.0/15"
verify 0 "mgroup from future0 group 225.0.0.0/16"
verify 0 "mroute from a1 group 225.0.0.0/8 to a2"
printf '%s\n' "mgroup from a1 group 225.0.0.0/15" > "/tmp/$NM/included"
verify 78 "include /tmp/$NM/included"

OK
