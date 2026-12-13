#!/bin/sh
# Verify IPv4 (*,G) routing on top of VLAN interfaces
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
topo basic vlan 100 110
ip addr add 10.100.0.1/24 dev a1.100
ip addr add 10.110.0.1/24 dev a1.110
ip addr add 20.100.0.1/24 dev a2.100
ip addr add 20.110.0.1/24 dev a2.110
ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
# vlan (*,G) multicast routing
phyint a1.100 enable
phyint a1.110 enable
phyint a2.110 enable
mroute from a1.100 group 225.1.2.3 to a1.110 a2.110
mroute from a2.110 group 225.3.2.1 to a1.110 a1.100
EOF
cat "/tmp/$NM/conf"

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

print "Starting collectors ..."
sniff a1.110 225.1.2.3
sniff a1.110 225.3.2.1
sniff a2.110 225.1.2.3
sniff a1.100 225.3.2.1

print "Starting emitters ..."
msend -q -c 3 -I a1.100 -t 2 -g 225.1.2.3
msend -q -c 3 -I a2.110 -t 2 -g 225.3.2.1
show_mroute

print "Analyzing ..."
lines1=$(heard a1.110 225.1.2.3)
lines2=$(heard a1.110 225.3.2.1)
lines3=$(heard a2.110 225.1.2.3)
lines4=$(heard a1.100 225.3.2.1)
echo " => $lines1 for 225.1.2.3 on a1.110, expected >= 2"
echo " => $lines2 for 225.3.2.1 on a1.110, expected >= 2"
echo " => $lines3 for 225.1.2.3 on a2.110, expected >= 2"
echo " => $lines4 for 225.3.2.1 on a1.100, expected >= 2"

########################################################################### DONE
# one frame lost due to initial (*,G) -> (S,G) setup
# shellcheck disable=SC2086 disable=SC2166
[ $lines1 -ge 2 -a $lines2 -ge 2 -a $lines3 -ge 2 -a $lines4 -ge 2 ] && OK
FAIL
