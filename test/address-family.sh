#!/bin/sh
# Verifies that routes and joins mixing IPv4 and IPv6 are rejected, from
# the .conf file, also for interfaces that do not exist yet, and over IPC
# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
topo basic
ip addr add 10.0.0.1/24  dev a1
ip addr add 20.0.0.1/24  dev a2
ip addr add 2001:1::1/64 dev a1
ip addr add 2001:2::1/64 dev a2
ip -br a

conf="/tmp/$NM/conf"
sock="/tmp/$NM/sock"

verify()
{
	expected=$1
	shift
	printf '%s\n' "phyint a1 enable" "phyint a2 enable" "$@" > "$conf"
	rc=0
	../src/smcrouted -N -F "$conf" -l info || rc=$?
	[ "$rc" -eq "$expected" ] || FAIL "Expected $expected, got $rc for $*"
}

for op in mroute mgroup; do
	suffix=""
	[ "$op" = mroute ] && suffix=" to a2"
	for iface in a1 future0; do
		verify 78 "$op from $iface source 10.0.0.9 group ff2e::42$suffix"
		verify 78 "$op from $iface source 2001:db8::9 group 232.1.2.3$suffix"
		verify 0 "$op from $iface source 10.0.0.9 group 232.1.2.3$suffix"
		verify 0 "$op from $iface source 2001:db8::9 group ff2e::42$suffix"
	done
done

verify 0
../src/smcrouted -f "$conf" -n -N -P "/tmp/$NM/pid" -l debug -u "$sock" &
sleep 1

ctl()
{
	timeout 5 ../src/smcroutectl -pu "$sock" "$@"
}

reject()
{
	rc=0
	ctl "$@" > "/tmp/$NM/reply" 2>&1 || rc=$?
	[ "$rc" -eq 1 ] || FAIL "Expected rejection, got $rc for $*"
	grep -Fq 'not the same address family' "/tmp/$NM/reply" || FAIL "Missing diagnostic for $*"
}

reject add a1 10.0.0.9 ff2e::42 a2
reject join a1 2001:db8::9 232.1.2.3
ctl show > "/tmp/$NM/routes" || FAIL "Cannot read routes"
ctl show groups > "/tmp/$NM/groups" || FAIL "Cannot read groups"
if grep -Eq 'ff2e::42|232[.]1[.]2[.]3' "/tmp/$NM/routes" "/tmp/$NM/groups"; then
	FAIL "Mixed-family entry was installed"
fi

OK
