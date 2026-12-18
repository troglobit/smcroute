#!/bin/sh
# Verifies proxy-limit: memberships above the limit are not learned,
# and a membership that goes away makes room for another.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

UP=/tmp/$NM/wan
DOWN=/tmp/$NM/lan
UIF=$(basename "$UP")
DIF=$(basename "$DOWN")
CTL="../src/smcroutectl -u /tmp/$NM/sock"

members()
{
    echo "-----------------------------------------------------------------------------------"
    $CTL -pd show members | tee "/tmp/$NM/members"
    echo "-----------------------------------------------------------------------------------"
}

print "Creating world ..."
topo isolated "$UP" "$DOWN"

ip addr add 10.0.0.1/24 dev "$UIF"
ip addr add 20.0.0.1/24 dev "$DIF"
nsenter --net="$DOWN" -- ip addr add 20.0.0.10/24 dev eth0
ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
proxy-limit 2
global-query-interval 5
global-response-interval 1

phyint $UIF enable upstream
phyint $DIF enable downstream
EOF
cat "/tmp/$NM/conf"

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

print "Joining four groups on downstream host ..."
for i in 1 2 3 4; do
	nsenter --net="$DOWN" -- timeout 60 mreceive -q -I eth0 -g "225.1.2.$i" -p "444$i" >/dev/null 2>&1 &
	echo $! >> "/tmp/$NM/PIDs"
	[ $i -eq 1 ] && first=$!
	sleep 1
done

members
num=$(grep -c "^225.1.2." "/tmp/$NM/members")
old=$(grep -c "^225.1.2.[12] " "/tmp/$NM/members")
echo " => $num memberships listed, expected 2"
echo " => $old of them 225.1.2.1 and 225.1.2.2, expected 2"

# shellcheck disable=SC2166 disable=SC2086
[ $num -eq 2 -a $old -eq 2 ] || FAIL

print "Leaving 225.1.2.1 ..."
kill "$first"
sleep 10

members
num=$(grep -c "^225.1.2." "/tmp/$NM/members")
old=$(grep -c "^225.1.2.1 " "/tmp/$NM/members")
new=$(grep -c "^225.1.2.[34] " "/tmp/$NM/members")
echo " => $num memberships listed, expected 2"
echo " => $old for 225.1.2.1, expected 0"
echo " => $new of 225.1.2.3 and 225.1.2.4, expected 1"

# shellcheck disable=SC2166 disable=SC2086
[ $num -eq 2 -a $old -eq 0 -a $new -eq 1 ] && OK
FAIL
