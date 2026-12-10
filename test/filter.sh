#!/bin/sh
# Verifies mfilter with IGMP/MLD proxying: memberships for denied groups
# are not learned and what the downstream sends to them is not forwarded,
# the longest matching prefix decides, and a reload drops the memberships
# that are no longer allowed.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"
check_dep mreceive

UP=/tmp/$NM/wan
DOWN=/tmp/$NM/lan
UIF=$(basename "$UP")
DIF=$(basename "$DOWN")
CTL="../src/smcroutectl -u /tmp/$NM/sock"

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

mfilter             deny  group 225.1.2.0/24
mfilter from $DIF   allow group 225.1.2.3
mfilter from nosuch allow group 225.1.2.5
mfilter             deny  group ff2e::42
EOF
cat "/tmp/$NM/conf"

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

print "Joining groups on downstream host ..."
i=4441
for group in 225.1.2.3 225.1.2.5 225.1.3.1 ff2e::42 ff2e::43; do
	nsenter --net="$DOWN" -- timeout 60 mreceive -q -I eth0 -g "$group" -p "$i" >/dev/null 2>&1 &
	echo $! >> "/tmp/$NM/PIDs"
	i=$((i + 1))
done
sleep 2

echo "-----------------------------------------------------------------------------------"
$CTL -pd show members | tee "/tmp/$NM/members"
echo "-----------------------------------------------------------------------------------"

print "Starting collector ..."
CAP=$(capture "$DOWN" "/tmp/$NM/pcap" 'dst 225.1.2.3 or dst 225.1.2.5 or dst ff2e::42')
sleep 1

print "Starting emitter ..."
nsenter --net="$UP" -- ping    -c 3 -W 1 -I eth0       -t 3 225.1.2.3 >/dev/null &
nsenter --net="$UP" -- ping    -c 3 -W 1 -I eth0       -t 3 225.1.2.5 >/dev/null &
nsenter --net="$UP" -- ping -6 -c 3 -W 1 -I 2001:1::10 -t 3 ff2e::42  >/dev/null
sleep 2
show_mroute
kill "$CAP"
sleep 1

print "Analyzing ..."
tshark -r "/tmp/$NM/pcap" 2>/dev/null | tee "/tmp/$NM/result"
lines1=$(grep ICMP "/tmp/$NM/result" | grep -c 225.1.2.3)
lines2=$(grep ICMP "/tmp/$NM/result" | grep -c 225.1.2.5)
lines3=$(grep ICMP "/tmp/$NM/result" | grep -c ff2e::42 )
allowed=$(grep -c "^225.1.2.3 \|^225.1.3.1 \|^ff2e::43 " "/tmp/$NM/members")
denied=$(grep -c "^225.1.2.5 \|^ff2e::42 " "/tmp/$NM/members")
echo " => $lines1 for 225.1.2.3 (allowed), expected >= 2"
echo " => $lines2 for 225.1.2.5 (denied), expected 0"
echo " => $lines3 for ff2e::42 (denied), expected 0"
echo " => $allowed allowed memberships listed, expected 3"
echo " => $denied denied memberships listed, expected 0"

# shellcheck disable=SC2166 disable=SC2086
[ $lines1 -ge 2 -a $lines2 -eq 0 -a $lines3 -eq 0 -a $allowed -eq 3 -a $denied -eq 0 ] || FAIL

print "Sending from downstream host ..."
CAP=$(capture "$UP" "/tmp/$NM/pcap2" 'dst 225.1.2.5 or dst 225.1.3.1')
sleep 1
nsenter --net="$DOWN" -- ping -c 3 -W 1 -I eth0 -t 3 225.1.2.5 >/dev/null &
nsenter --net="$DOWN" -- ping -c 3 -W 1 -I eth0 -t 3 225.1.3.1 >/dev/null
sleep 2
kill "$CAP"
sleep 1

tshark -r "/tmp/$NM/pcap2" 2>/dev/null | tee "/tmp/$NM/result"
lines1=$(grep ICMP "/tmp/$NM/result" | grep -c 225.1.3.1)
lines2=$(grep ICMP "/tmp/$NM/result" | grep -c 225.1.2.5)
echo " => $lines1 for 225.1.3.1 (allowed) on upstream, expected >= 2"
echo " => $lines2 for 225.1.2.5 (denied) on upstream, expected 0"

# shellcheck disable=SC2166 disable=SC2086
[ $lines1 -ge 2 -a $lines2 -eq 0 ] || FAIL

print "Denying 225.1.2.3 and reloading ..."
sed -i "/allow group 225.1.2.3/d" "/tmp/$NM/conf"
cat "/tmp/$NM/conf"
$CTL reload
sleep 1

echo "-----------------------------------------------------------------------------------"
$CTL -pd show members | tee "/tmp/$NM/members"
echo "-----------------------------------------------------------------------------------"
allowed=$(grep -c "^225.1.3.1 \|^ff2e::43 " "/tmp/$NM/members")
denied=$(grep -c "^225.1.2.3 " "/tmp/$NM/members")
echo " => $allowed allowed memberships listed, expected 2"
echo " => $denied denied memberships listed, expected 0"

# shellcheck disable=SC2166 disable=SC2086
[ $allowed -eq 2 -a $denied -eq 0 ] && OK
FAIL
