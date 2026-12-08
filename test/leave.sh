#!/bin/sh
# Verifies the last member queries: when the member of a group leaves,
# the first group-specific query goes out at once and the second one
# last member interval later.  A repeated leave starts no new queries.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"
check_dep mreceive

DOWN=/tmp/$NM/lan
DIF=$(basename "$DOWN")
GROUP=225.1.2.3

print "Creating world ..."
topo isolated "$DOWN"

ip addr add 20.0.0.1/24 dev "$DIF"
nsenter --net="$DOWN" -- ip addr add 20.0.0.10/24 dev eth0

ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
phyint $DIF enable downstream
EOF
cat "/tmp/$NM/conf"

print "Starting control traffic collector on downstream host ..."
nsenter --net="$DOWN" -- tshark -lni eth0 -w "/tmp/$NM/ctrl.pcap" igmp 2>/dev/null &
CTRL=$!
echo $CTRL >> "/tmp/$NM/PIDs"
sleep 1

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" \
		 > "/tmp/$NM/log" 2>&1 &
sleep 2

print "Joining $GROUP on downstream host for 3 sec ..."
nsenter --net="$DOWN" -- timeout 3 mreceive -q -I eth0 -g $GROUP >/dev/null 2>&1 &
echo $! >> "/tmp/$NM/PIDs"

print "Waiting for the host to leave and the group to time out ..."
for _ in 1 2 3 4 5 6 7 8; do
    grep -q "Membership for $GROUP on $DIF timed out" "/tmp/$NM/log" && break
    sleep 1
done
kill $CTRL
sleep 1
cat "/tmp/$NM/log"

print "Analyzing ..."
# Epoch time of all frames matching a display filter
frames()
{
    tshark -n -r "/tmp/$NM/ctrl.pcap" -Y "$1" -T fields -e frame.time_epoch 2>/dev/null
}

leave=$(frames "igmp.type == 0x22 && igmp.record_type == 3" | head -1)
queries=$(frames "igmp.type == 0x11 && ip.dst == $GROUP")
echo " => leave at $leave, group-specific queries at:"
echo "$queries"
[ -n "$leave" ] || FAIL "No leave seen"
grep -q "Membership for $GROUP on $DIF timed out" "/tmp/$NM/log" || FAIL "No group timeout"

# shellcheck disable=SC2086
echo $queries | awk -v leave="$leave" '
    NF != 2                        { print "expected 2 queries, got " NF; exit 1 }
    $1 - leave > 0.5               { print "first query " $1 - leave " s after the leave"; exit 1 }
    $2 - $1 < 0.5 || $2 - $1 > 1.5 { print "second query " $2 - $1 " s after the first"; exit 1 }
' || FAIL

OK
