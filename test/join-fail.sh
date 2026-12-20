#!/bin/sh
# Verifies that a join that fails leaves no group behind, so it can be
# retried once the interface exists or the kernel accepts it

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
ip link add a1 type dummy
ip link set a1 multicast on up
ip addr add 10.0.0.1/24 dev a1
ip -br a

print "Starting smcrouted ..."
touch "/tmp/$NM/conf"
../src/smcrouted -f "/tmp/$NM/conf" -n -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

ctl()
{
    ../src/smcroutectl -pu "/tmp/$NM/sock" "$@"
}

# expect DESCRIPTION RC TEXT CMD..., TEXT is matched in the reply, - for none
expect()
{
    desc=$1 want=$2 text=$3
    shift 3
    rc=0
    ctl "$@" > "/tmp/$NM/reply" 2>&1 || rc=$?
    cat "/tmp/$NM/reply"
    [ "$rc" -eq "$want" ] || FAIL "$desc: exit $rc, expected $want"
    [ "$text" = "-" ] || grep -Fq "$text" "/tmp/$NM/reply" || FAIL "$desc: reply lacks '$text'"
}

listed()
{
    ctl show groups | grep -Fq "$1"
}

memberships()
{
    ip maddr show dev "$1" | grep -c "$2"
}

print "Joining on an interface that does not exist ..."
expect "join on missing interface"  1 "unknown interface nosuch" join nosuch 225.1.2.3
listed 225.1.2.3 && FAIL "Failed join is listed"
expect "retry of a failed join"     1 "unknown interface nosuch" join nosuch 225.1.2.3
expect "leave of a failed join"     1 "No group"                 leave nosuch 225.1.2.3

print "Joining on a wildcard before any interface matches ..."
expect "wildcard matching nothing"  1 "unknown interface b+"     join b+ 225.4.4.4
ip link add b1 type dummy
ip link set b1 multicast on up
expect "wildcard after b1 appears"  0 -                          join b+ 225.4.4.4
[ "$(memberships b1 225.4.4.4)" -eq 1 ] || FAIL "Wildcard join did not reach b1"
listed 225.4.4.4 || FAIL "Wildcard join is not listed"

print "Joining when the kernel refuses every membership ..."
sysctl -qw net.ipv4.igmp_max_memberships=0 || SKIP "Cannot set igmp_max_memberships"
expect "join refused by kernel"     1 -                          join a1 225.5.5.5
[ "$(memberships a1 225.5.5.5)" -eq 0 ] || FAIL "Refused join is a member"
listed 225.5.5.5 && FAIL "Refused join is listed"
sysctl -qw net.ipv4.igmp_max_memberships=20
expect "join once kernel allows it" 0 -                          join a1 225.5.5.5
[ "$(memberships a1 225.5.5.5)" -eq 1 ] || FAIL "Join after refusal is not a member"
expect "second join of a group"     1 "Already joined"           join a1 225.5.5.5

OK
