#!/bin/sh
# Verifies the per-protocol phyint settings: IGMP and MLD each with
# their own query interval, an IGMP version, mrdisc for IGMP only, and
# MLD turned off.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

check_dep jq

DOWN=/tmp/$NM/lan
DIF=$(basename "$DOWN")

print "Creating world ..."
topo isolated "$DOWN"

ip addr add 20.0.0.1/24 dev "$DIF"
nsenter --net="$DOWN" -- ip addr add 20.0.0.10/24 dev eth0

ip -br a

print "Verifying out of range values are rejected ..."
echo "phyint $DIF enable downstream igmp-robustness 99" > "/tmp/$NM/bad"
../src/smcrouted -F "/tmp/$NM/bad" && FAIL "igmp-robustness 99 accepted"

print "Creating config ..."
cat <<EOF2 > "/tmp/$NM/conf"
phyint $DIF enable downstream igmp-mrdisc igmpv2 igmp-query-interval 2 igmp-robustness 3 mld-query-interval 6 mld-response-interval 3
EOF2
cat "/tmp/$NM/conf"

print "Starting control traffic collector on downstream host ..."
CTRL=$(capture "$DOWN" "/tmp/$NM/ctrl")
sleep 1

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

print "Collecting queries for 5 sec ..."
sleep 5
kill $CTRL

print "Analyzing ..."
cat "/tmp/$NM/ctrl"
igmp2=$(grep -c "IGMP v2 query, general" "/tmp/$NM/ctrl")
igmp3=$(grep -c "IGMP v3 query" "/tmp/$NM/ctrl")
mld=$(grep -c "MLD v2 query, general" "/tmp/$NM/ctrl")
resp=$(sed -n 's/.*MLD v2 query, general, max resp \([0-9.]*\).*/\1/p' "/tmp/$NM/ctrl" | sort -u | tr '\n' ' ')
echo " => $igmp2 IGMPv2 general queries, expected >= 4: 3 at startup, then every 2 sec"
echo " => $igmp3 IGMPv3 queries, expected 0"
echo " => $mld MLD general queries, expected 2: at startup, the next after 6 sec"
echo " => MLD max response time(s), in sec: $resp, expected 3.0"
adv4=$(grep -c "> 224.0.0.106  *mrdisc advert" "/tmp/$NM/ctrl")
adv6=$(grep -c "> ff02::6a  *mrdisc advert" "/tmp/$NM/ctrl")
echo " => $adv4 IGMP mrdisc advertisements, expected >= 1"
echo " => $adv6 MLD mrdisc advertisements, expected 0"

# shellcheck disable=SC2166 disable=SC2086
[ $igmp2 -ge 4 -a $igmp3 -eq 0 -a $mld -eq 2 -a "$resp" = "3.0 " -a $adv4 -ge 1 -a $adv6 -eq 0 ] || FAIL

print "Verifying JSON ..."
../src/smcroutectl -j -u "/tmp/$NM/sock" show interfaces | tee "/tmp/$NM/ifaces"
jq -e --arg dif "$DIF" 'any(.interfaces[]; .name == $dif
	and .mrdisc and .igmp.mrdisc and (.mld.mrdisc | not)
	and .igmp.version == 2 and .igmp."query-interval" == 2 and .igmp.robustness == 3
	and .igmp."response-interval" == null
	and .mld.enabled and .mld.version == null and .mld."query-interval" == 6
	and .mld."response-interval" == 3 and .mld.robustness == null)' "/tmp/$NM/ifaces" || FAIL
../src/smcroutectl -j -u "/tmp/$NM/sock" show querier | tee "/tmp/$NM/querier"
jq -e 'any(.querier[]; .family == "ipv4" and .interval == 2 and .version == 2)
   and any(.querier[]; .family == "ipv6" and .interval == 6 and .version == 2)' "/tmp/$NM/querier" || FAIL

print "Turning MLD off ..."
echo "phyint $DIF enable downstream mld off" > "/tmp/$NM/conf"
../src/smcroutectl -u "/tmp/$NM/sock" reload
sleep 1
../src/smcroutectl -j -u "/tmp/$NM/sock" show querier | tee "/tmp/$NM/querier"
jq -e 'any(.querier[]; .family == "ipv4" and .interval == 125 and .version == 3)
   and all(.querier[]; .family != "ipv6")' "/tmp/$NM/querier" || FAIL

OK
