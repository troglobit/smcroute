#!/bin/sh
# Smoke test for FreeBSD, run as root from the top directory, not part of
# `make check`: smcrouted starts, announces itself with mrdisc, routes a
# (*,G) between two epair interfaces, and proxies a group that a host on
# the downstream joins.  The far ends of the pairs are in VNET jails, and
# only tools from the base system are used.
#
#     jail: left                                    jail: right
#     epair0b ------- epair0a  smcrouted  epair1a ------- epair1b
#     10.0.0.10       10.0.0.1            20.0.0.1        20.0.0.10
#     2001:1::10      2001:1::1           2001:2::1       2001:2::10
#
# IPv6 is tested when ip6_mroute.ko can be loaded.

DIR=$(mktemp -d /tmp/smcroute.XXXXXX)
GROUP=225.1.2.3
GROUP6=ff2e::42
JOINED=225.1.2.5

cleanup()
{
    [ -f "$DIR/pid" ] && kill "$(cat "$DIR/pid")" 2>/dev/null
    jail -r left right   2>/dev/null
    ifconfig "${A}a" destroy 2>/dev/null
    ifconfig "${B}a" destroy 2>/dev/null
    rm -rf "$DIR"
}

SKIP()
{
    echo "SKIP: $*"
    exit 0
}

FAIL()
{
    echo "FAIL: $*"
    echo "-----------------------------------------------------------------------"
    cat "$DIR/log"
    ./src/smcroutectl -u "$DIR/sock" show interfaces
    ./src/smcroutectl -u "$DIR/sock" show routes
    netstat -g
    ifconfig -a
    exit 1
}

# Expect two packets matching the tcpdump FILTER in jail right while CMD
# runs in jail left
#   routed FILTER CMD...
routed()
{
    filter=$1
    shift

    # shellcheck disable=SC2086
    jexec right timeout 15 tcpdump -n -c 2 -i "${B}b" $filter &
    TCPDUMP=$!
    sleep 3
    jexec left "$@" >/dev/null
    wait $TCPDUMP
}

kldload -n ip_mroute 2>/dev/null
kldstat -q -m ip_mroute || SKIP "no multicast routing in this kernel"
[ "$(sysctl -n kern.features.vimage 2>/dev/null)" = "1" ] || SKIP "no VNET jails in this kernel"
kldload -n ip6_mroute 2>/dev/null
kldstat -q -m ip6_mroute && IPV6=1
echo ">> IPv6 multicast routing: ${IPV6:-0}"

trap cleanup EXIT

echo ">> Creating world ..."
A=$(ifconfig epair create) || SKIP "cannot create epair interfaces"
B=$(ifconfig epair create)
A=${A%a}
B=${B%a}

jail -c name=left  vnet persist
jail -c name=right vnet persist
ifconfig "${A}b" vnet left
ifconfig "${B}b" vnet right

ifconfig "${A}a" inet 10.0.0.1/24 up
ifconfig "${B}a" inet 20.0.0.1/24 up
jexec left  ifconfig "${A}b" inet 10.0.0.10/24 up
jexec right ifconfig "${B}b" inet 20.0.0.10/24 up
if [ -n "$IPV6" ]; then
    ifconfig "${A}a" inet6 -ifdisabled 2001:1::1/64
    ifconfig "${B}a" inet6 -ifdisabled 2001:2::1/64
    jexec left  ifconfig "${A}b" inet6 -ifdisabled 2001:1::10/64
    jexec right ifconfig "${B}b" inet6 -ifdisabled 2001:2::10/64
    jexec left route -6 add default 2001:1::1
    sleep 3			# duplicate address detection
fi
ifconfig "${A}a"
ifconfig "${B}a"

echo ">> Starting smcrouted ..."
cat <<EOF > "$DIR/conf"
phyint ${A}a enable mrdisc upstream
phyint ${B}a enable downstream
mroute from ${A}a group $GROUP to ${B}a
mroute from ${B}a group $GROUP to ${A}a
EOF
[ -n "$IPV6" ] && echo "mroute from ${A}a group $GROUP6 to ${B}a" >> "$DIR/conf"
cat "$DIR/conf"
./src/smcrouted -f "$DIR/conf" -n -N -m 4 -P "$DIR/pid" -l debug -u "$DIR/sock" > "$DIR/log" 2>&1 &
sleep 2
./src/smcroutectl -u "$DIR/sock" show interfaces || FAIL "smcrouted is not running"
./src/smcroutectl -u "$DIR/sock" show routes | grep -q "$GROUP" || FAIL "no route for $GROUP"
grep -q "Parse error" "$DIR/log" && FAIL "smcrouted does not accept the .conf file"

echo ">> Waiting for a multicast router advertisement in jail left ..."
jexec left timeout 15 tcpdump -n -c 1 -i "${A}b" ip dst 224.0.0.106 \
    || FAIL "no mrdisc advertisement on ${A}b"

echo ">> Sending to $GROUP from jail left, listening in jail right ..."
routed "ip dst $GROUP" ping -c 5 -T 3 -I 10.0.0.10 $GROUP \
    || FAIL "$GROUP was not routed to ${B}b"

# FreeBSD loops the routed packets back on ${B}a, which must not move the route
grep "Moved (" "$DIR/log" && FAIL "route moved to the outbound interface"

if [ -n "$IPV6" ]; then
    echo ">> Waiting for an IPv6 multicast router advertisement in jail left ..."
    jexec left timeout 15 tcpdump -n -c 1 -i "${A}b" ip6 dst ff02::6a \
	|| FAIL "no IPv6 mrdisc advertisement on ${A}b"

    echo ">> Sending to $GROUP6 from jail left, listening in jail right ..."
    routed "ip6 dst $GROUP6" ping -6 -c 5 -m 3 -I "${A}b" -S 2001:1::10 $GROUP6 \
	|| FAIL "$GROUP6 was not routed to ${B}b"
fi

echo ">> Joining $JOINED in jail right, no route is configured for it ..."
if ./src/smcroutectl -u "$DIR/sock" show members >/dev/null 2>&1 && command -v mtest >/dev/null; then
    (echo "j $JOINED ${B}b"; sleep 20) | jexec right mtest &
    sleep 3
    ./src/smcroutectl -u "$DIR/sock" show members | tee "$DIR/members"
    grep -q "$JOINED" "$DIR/members" \
	|| FAIL "no membership for $JOINED on ${B}a"

    routed "ip dst $JOINED" ping -c 5 -T 3 -I 10.0.0.10 $JOINED \
	|| FAIL "$JOINED was not routed to ${B}b"
else
    echo "Built without proxy support, or no mtest(8), skipping"
fi

cat "$DIR/log"
./src/smcroutectl -u "$DIR/sock" show routes
netstat -g
echo "OK"
