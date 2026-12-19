#!/bin/sh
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

verify 0 "mgroup from a1 group 225.0.0.0/20"
verify 78 "mgroup from a1 group 225.0.0.0/19"
verify 0 "mgroup from a1 source 10.0.0.0/26 group 232.1.2.0/26"
verify 78 "mgroup from a1 source 10.0.0.0/25 group 232.1.2.0/26"
verify 78 "mgroup from a1 group 225.0.0.0/0"
verify 78 "mgroup from future0 group 225.0.0.0/19"
verify 0 "mgroup from future0 group 225.0.0.0/20"
verify 0 "mroute from a1 group 225.0.0.0/8 to a2"
printf '%s\n' "mgroup from a1 group 225.0.0.0/19" > "/tmp/$NM/included"
verify 78 "include /tmp/$NM/included"

OK
