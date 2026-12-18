#!/bin/sh
# Verifies proxy queries from the unspecified address: a downstream
# without an address queries from 0.0.0.0 and ::, as does one with an
# address and the proxy-querier flag, and both stand down as soon as a
# real querier is heard.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

LAN1=/tmp/$NM/lan1
LAN2=/tmp/$NM/lan2
IF1=$(basename "$LAN1")
IF2=$(basename "$LAN2")

print "Creating world ..."
topo isolated "$LAN1" "$LAN2"

ip addr add 20.0.0.1/24 dev "$IF1"
nsenter --net="$LAN1" -- ip addr add 20.0.0.10/24 dev eth0
nsenter --net="$LAN2" -- ip addr add 30.0.0.10/24 dev eth0

ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
global-query-interval 4
router-alert off
phyint $IF1 enable downstream proxy-querier
phyint $IF2 enable downstream
EOF
cat "/tmp/$NM/conf"

print "Starting control traffic collectors ..."
C1=$(capture "$LAN1" "/tmp/$NM/lan1.ctrl")
C2=$(capture "$LAN2" "/tmp/$NM/lan2.ctrl")
sleep 1

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 5
kill $C1 $C2

print "Sending an IGMPv2 general query from the host on $IF1 ..."
nsenter --net="$LAN1" -- mprobe -I eth0 -V 2 query
sleep 1

print "Verifying the host is now querier on $IF1 ..."
../src/smcroutectl -u "/tmp/$NM/sock" -d show members | tee "/tmp/$NM/members"
../src/smcroutectl -u "/tmp/$NM/sock" show querier | tee "/tmp/$NM/querier"
C1=$(capture "$LAN1" "/tmp/$NM/lan1-after.ctrl")
sleep 5
kill $C1

print "Analyzing ..."
cat "/tmp/$NM/lan1.ctrl"
q1=$(grep -c " 0.0.0.0 > .* IGMP v3 query, general" "/tmp/$NM/lan1.ctrl")
noopt=$(grep -c " 0.0.0.0 > .* IGMP v3 query, general.*, no router alert" "/tmp/$NM/lan1.ctrl")
q2=$(grep -c " 0.0.0.0 > .* IGMP v3 query, general" "/tmp/$NM/lan2.ctrl")
m1=$(grep -c " :: > .* MLD v2 query, general" "/tmp/$NM/lan1.ctrl")
m2=$(grep -c " fe80:.* > .* MLD v2 query, general" "/tmp/$NM/lan2.ctrl")
after=$(grep -c " 0.0.0.0 > .* IGMP v[0-9] query" "/tmp/$NM/lan1-after.ctrl")
host=$(grep -c "^$IF1 .*downstream *20.0.0.10" "/tmp/$NM/members")
querier=$(grep -c "^$IF1 *IGMP *proxy *20.0.0.10 " "/tmp/$NM/querier")
echo " => $q1 IGMP queries from 0.0.0.0 on $IF1 (proxy-querier), expected >= 2"
echo " => $noopt of them without Router Alert, expected $q1"
echo " => $q2 IGMP queries from 0.0.0.0 on $IF2 (no address), expected >= 2"
echo " => $m1 MLD queries from :: on $IF1, expected >= 2"
echo " => $m2 MLD queries from the link-local address on $IF2, expected >= 2"
echo " => $host lines showing the host as IGMP querier on $IF1, expected 1"
echo " => $querier lines of show querier with the host as IGMP querier on $IF1, expected 1"
echo " => $after IGMP queries from 0.0.0.0 on $IF1 after standing down, expected 0"

# shellcheck disable=SC2166 disable=SC2086
[ $q1 -ge 2 -a $q2 -ge 2 -a $m1 -ge 2 -a $m2 -ge 2 -a $host -eq 1 -a $querier -eq 1 -a $after -eq 0 -a $noopt -eq $q1 ] && OK
FAIL
