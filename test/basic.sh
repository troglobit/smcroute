#!/bin/sh
# Verifies IPv4 (S,G) and (*,G) rules by injecting frames on one
# interface and verifying reception on another.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
topo basic
ip addr add 10.0.0.1/24 dev a1
ip addr add 20.0.0.1/24 dev a2
ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
# basic (*,G) multicast routing
phyint a1 enable
phyint a2 enable

mgroup from a1 source 10.0.0.1 group 225.3.2.1
mroute from a1 source 10.0.0.1 group 225.3.2.1 to a2

mgroup from a1 group 225.1.2.3
mroute from a1 group 225.1.2.3 to a2
EOF
cat "/tmp/$NM/conf"

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

echo "-----------------------------------------------------------------------------------"
../src/smcroutectl -pu "/tmp/$NM/sock" show interfaces
echo "-----------------------------------------------------------------------------------"
ip maddress
echo "-----------------------------------------------------------------------------------"
cat /proc/net/mcfilter
echo "-----------------------------------------------------------------------------------"
../src/smcroutectl -pu "/tmp/$NM/sock" show groups

print "Starting collectors on a2 ..."
for group in 225.3.2.1 225.1.2.3 225.1.2.4 225.1.2.5; do
    sniff a2 $group
done

print "Adding IPC routes ..."
../src/smcroutectl -u "/tmp/$NM/sock" add a1 225.1.2.4 a2
../src/smcroutectl -u "/tmp/$NM/sock" add a1 10.0.0.1 225.1.2.5 a2
show_mroute

print "Starting emitter ..."
msend -q -c 3 -I a1 -t 2 -g 225.3.2.1
msend -q -c 3 -I a1 -t 2 -g 225.1.2.3
msend -q -c 3 -I a1 -t 2 -g 225.1.2.4
msend -q -c 3 -I a1 -t 2 -g 225.1.2.5
show_mroute

print "Analyzing ..."
lines1=$(heard a2 225.1.2.3)
lines2=$(heard a2 225.3.2.1)
lines3=$(heard a2 225.1.2.4)
lines4=$(heard a2 225.1.2.5)
echo " => $lines1 for 225.1.2.3, expected => 2"
echo " => $lines2 for 225.3.2.1, expected => 3"
echo " => $lines3 for 225.1.2.4, expected => 2"
echo " => $lines4 for 225.1.2.5, expected => 3"

########################################################################### DONE
# Expect one frame lost due to initial (*,G) -> (S,G) route setup, while
# we don't expect any frame loss in pure (S,G) routes
# shellcheck disable=SC2166 disable=SC2086
[ $lines1 -ge 2 -a $lines2 -eq 3 -a $lines3 -ge 2 -a $lines4 -eq 3 ] && OK
FAIL
