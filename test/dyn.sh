#!/bin/sh
# Verifies (*,G/LEN) and (S/LEN,G) routing by injecting frames on one
# interface and verifying reception on another.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
topo basic
ip addr add 10.0.0.1/24 dev a1
ip addr add 20.0.0.1/24 dev a2
ip addr add 2001:1::1/64 dev a1
ip addr add   fc00::42/64 dev a1
ip addr add 2001:2::1/64 dev a2
ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
# basic (*,G/LEN) multicast routing
phyint a1 enable
phyint a2 enable

mroute from a1 group 225.1.2.3/24 to a2
mroute from a1 group ff2e::42/121 to a2

mroute from a1 source 10.0.0.1/24 group 225.3.2.1 to a2
mroute from a1 source fc00::1/64  group ff04::114 to a2

mroute from a1 source 10.0.0.1 group 225.3.3.3/24 to a2
EOF
cat "/tmp/$NM/conf"

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

echo "-----------------------------------------------------------------------------------"
../src/smcroutectl -pu "/tmp/$NM/sock" show interfaces
echo "-----------------------------------------------------------------------------------"
../src/smcroutectl -pu "/tmp/$NM/sock" show routes

print "Starting collectors on a2 ..."
for group in 225.1.2.1 225.1.2.201 ff2e::42 ff2e::7f 225.3.2.1 ff04::114 225.3.3.1; do
    sniff a2 $group
done

print "Starting emitter ..."
msend -q -c 3 -I a1       -t 2 -g 225.1.2.1
msend -q -c 3 -I a1       -t 2 -g 225.1.2.201
msend -q -c 3 -i fc00::42 -t 2 -g ff2e::42
msend -q -c 3 -i fc00::42 -t 2 -g ff2e::7f
msend -q -c 3 -I a1       -t 2 -g 225.3.2.1
msend -q -c 3 -i fc00::42 -t 2 -g ff04::114
msend -q -c 3 -I a1       -t 2 -g 225.3.3.1
show_mroute

print "Analyzing ..."
lines1=$(heard a2 225.1.2.1)
lines2=$(heard a2 225.1.2.201)
lines3=$(heard a2 ff2e::42)
lines4=$(heard a2 ff2e::7f)
lines5=$(heard a2 225.3.2.1)
lines6=$(heard a2 ff04::114)
lines7=$(heard a2 225.3.3.1)
echo " => $lines1 for 225.1.2.1,   expected >= 2"
echo " => $lines2 for 225.1.2.201, expected >= 2"
echo " => $lines3 for ff2e::42,    expected >= 2"
echo " => $lines4 for ff2e::7f,    expected >= 2"
echo " => $lines5 for 225.3.2.1,   expected >= 2"
echo " => $lines6 for ff04::114,   expected >= 2"
echo " => $lines7 for 225.3.3.1,   expected >= 2"

########################################################################### DONE
# Expect one frame lost due to initial (*,G) -> (S,G) route setup
# shellcheck disable=SC2166 disable=SC2086
[ $lines1 -ge 2 -a $lines2 -ge 2 -a $lines3 -ge 2 -a $lines4 -ge 2 -a $lines5 -ge 2 -a $lines6 -ge 2 -a $lines7 -ge 2 ] && OK
FAIL
