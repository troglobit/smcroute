#!/bin/sh
# Verifies the host side of the proxy: memberships learned on the
# downstream are reported on the upstream, any-source and
# source-specific alike, and an SSM stream is routed through.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

UP=/tmp/$NM/wan
DOWN=/tmp/$NM/lan
UIF=$(basename "$UP")
DIF=$(basename "$DOWN")

print "Creating world ..."
topo isolated "$UP" "$DOWN"

ip addr add 10.0.0.1/24 dev "$UIF"
ip addr add 2001:1::1/64 dev "$UIF"
nsenter --net="$UP" -- ip addr add 10.0.0.10/24 dev eth0
nsenter --net="$UP" -- ip addr add 2001:1::10/64 dev eth0

ip addr add 20.0.0.1/24 dev "$DIF"
ip addr add 2001:2::1/64 dev "$DIF"
nsenter --net="$DOWN" -- ip addr add 20.0.0.10/24 dev eth0
nsenter --net="$DOWN" -- ip addr add 2001:2::10/64 dev eth0

ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
phyint $UIF enable upstream
phyint $DIF enable downstream
EOF
cat "/tmp/$NM/conf"

print "Starting control traffic collector on upstream ..."
CTRL=$(capture "$UP" "/tmp/$NM/ctrl")
sleep 1

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 2

print "Joining groups on downstream host for 8 sec ..."
nsenter --net="$DOWN" -- timeout 8 mreceive -q -I eth0 -g 225.1.2.3 -p 4441 >/dev/null 2>&1 &
echo $! >> "/tmp/$NM/PIDs"
nsenter --net="$DOWN" -- timeout 8 mreceive -q -I eth0 -g 232.1.1.1 -s 10.0.0.10 -p 4442 >/dev/null 2>&1 &
echo $! >> "/tmp/$NM/PIDs"
nsenter --net="$DOWN" -- timeout 8 mreceive -q -I eth0 -g ff2e::42 -p 4443 >/dev/null 2>&1 &
echo $! >> "/tmp/$NM/PIDs"
sleep 2

print "Verifying forwarding ..."
sniff eth0 225.1.2.3 "$DOWN"
sniff eth0 232.1.1.1 "$DOWN"
nsenter --net="$UP" -- msend -q -c 3 -I eth0 -t 3 -g 225.1.2.3
nsenter --net="$UP" -- msend -q -c 3 -I eth0 -t 3 -g 232.1.1.1
show_mroute
data1=$(heard eth0 225.1.2.3 "$DOWN")
data2=$(heard eth0 232.1.1.1 "$DOWN")

print "Waiting for the host to leave ..."
sleep 6
kill $CTRL

print "Analyzing ..."
cat "/tmp/$NM/ctrl"
asm=$(grep -c " 10.0.0.1 > .* IGMP v3 report 225.1.2.3, .*exclude {}" "/tmp/$NM/ctrl")
ssm=$(grep -c " 10.0.0.1 > .* IGMP v3 report 232.1.1.1, .*{10.0.0.10}" "/tmp/$NM/ctrl")
mld=$(grep -c " fe80:.* MLD v2 report ff2e::42, " "/tmp/$NM/ctrl")
left=$(grep -c " 10.0.0.1 > .* IGMP v3 leave 225.1.2.3, " "/tmp/$NM/ctrl")
echo " => $asm upstream joins of 225.1.2.3, expected >= 1"
echo " => $ssm upstream joins of (10.0.0.10,232.1.1.1), expected >= 1"
echo " => $mld upstream MLDv2 reports, expected >= 1"
echo " => $left upstream leaves of 225.1.2.3, expected >= 1"
echo " => $data1 frames of 225.1.2.3 forwarded, expected >= 2"
echo " => $data2 frames of 232.1.1.1 forwarded, expected >= 2"

# shellcheck disable=SC2166 disable=SC2086
[ $asm -ge 1 -a $ssm -ge 1 -a $mld -ge 1 -a $left -ge 1 -a $data1 -ge 2 -a $data2 -ge 2 ] && OK
FAIL
