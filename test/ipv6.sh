#!/bin/sh
# Verifies IPv6 (S,G) and (*,G) rules, both from .conf file and IPC, by
# injecting frames on one interface and verify reception on another.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
topo basic

# IP world ...
ip addr add 2001:1::1/64 dev a1
ip addr add   fc00::1/64 dev a1
ip addr add 2001:2::1/64 dev a2
ip addr add 2001:2:3:4:6:7:12:1/64 dev a2
ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
# ipv6 (*,G) multicast routing
phyint a1 enable
phyint a2 enable

mgroup from a1 source fc00::1 group ff04:0:0:0:0:0:0:114
mroute from a1 source fc00::1 group ff04:0:0:0:0:0:0:114 to a2

mgroup from a1 group ff2e::42
mroute from a1 group ff2e::42 to a2

mroute from a1 group ff2e::7 to a2
EOF
cat "/tmp/$NM/conf"

print "Starting smcrouted ..."
../src/smcrouted -c 5 -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

echo "-----------------------------------------------------------------------------------"
../src/smcroutectl -pu "/tmp/$NM/sock" show interfaces
echo "-----------------------------------------------------------------------------------"
ip -6 maddress
echo "-----------------------------------------------------------------------------------"
cat /proc/net/mcfilter6
echo "-----------------------------------------------------------------------------------"
../src/smcroutectl -pu "/tmp/$NM/sock" show groups

print "Starting collectors on a2 ..."
for group in ff04::114 ff2e::42 ff2e::43 ff2e::44; do
    sniff a2 $group
done

../src/smcroutectl -u "/tmp/$NM/sock" add a1         ff2e::43 a2
../src/smcroutectl -u "/tmp/$NM/sock" add a1 fc00::1 ff2e::44 a2
show_mroute

print "Starting emitter ..."
msend -q -c 3 -i fc00::1   -t 3 -g ff04::114
msend -q -c 3 -i 2001:1::1 -t 3 -g ff2e::42
msend -q -c 3 -i 2001:1::1 -t 3 -g ff2e::43
msend -q -c 3 -i fc00::1   -t 3 -g ff2e::44
msend -q -c 3 -i 2001:2:3:4:6:7:12:1 -t 3 -g ff2e::7
show_mroute

print "Analyzing ..."
lines1=$(heard a2 ff04::114)
lines2=$(heard a2 ff2e::42)
lines3=$(heard a2 ff2e::43)
lines4=$(heard a2 ff2e::44)
echo " => $lines1 for group ff04::114, expected => 3"
echo " => $lines2 for group ff2e::42,  expected => 2"
echo " => $lines3 for group ff2e::43,  expected => 2"
echo " => $lines4 for group ff2e::44,  expected => 3"

sleep 10
show_mroute

########################################################################### DONE
# one frame lost due to initial (*,G) -> (S,G) route setup
# no frames lost in pure (S,G) route
# shellcheck disable=SC2166 disable=SC2086
[ $lines1 -eq 3 -a $lines2 -ge 2 -a $lines3 -ge 2 -a $lines4 -eq 3 ] && OK
FAIL
