#!/bin/sh
# Verifies multicast router discovery, RFC 4286, for IPv4 and IPv6:
# periodic advertisements, an advertisement in reply to a solicitation,
# and a termination when the mrdisc flag is removed and when smcrouted
# stops.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

LAN=/tmp/$NM/lan
DIF=$(basename "$LAN")

print "Creating world ..."
topo isolated "$LAN"

ip addr add 20.0.0.1/24 dev "$DIF"
nsenter --net="$LAN" -- ip addr add 20.0.0.10/24 dev eth0
sleep 2				# IPv6 link-local addresses

ip -br a

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
phyint $DIF enable mrdisc
EOF
cat "/tmp/$NM/conf"

CTRL=$(capture "$LAN" "/tmp/$NM/ctrl")
sleep 1

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" -m 4 &
SMCROUTED=$!

print "Waiting for two advertisements, 4 sec apart ..."
sleep 5

print "Soliciting from the host ..."
nsenter --net="$LAN" -- mprobe -I eth0 -4 solicit
nsenter --net="$LAN" -- mprobe -I eth0 -6 solicit
sleep 1

print "Reloading without mrdisc, then with it again ..."
echo "phyint $DIF enable" > "/tmp/$NM/conf"
../src/smcroutectl -u "/tmp/$NM/sock" reload
sleep 1
echo "phyint $DIF enable mrdisc" > "/tmp/$NM/conf"
../src/smcroutectl -u "/tmp/$NM/sock" reload
sleep 1

print "Stopping smcrouted ..."
kill $SMCROUTED
sleep 1
kill "$CTRL"

print "Analyzing ..."
cat "/tmp/$NM/ctrl"

# Time, in seconds, of all messages matching a pattern
frames()
{
    grep "$1" "/tmp/$NM/ctrl" | awk '{ print $1 }'
}

# Number of advertisements, and of them within 0.5 sec after the solicitation
replies()
{
    sol=$(frames "$2" | head -1)
    frames "$1" | awk -v sol="$sol" '
        sol != "" && $1 >= sol && $1 - sol < 0.5 { n++ }
        END { print NR, n + 0 }'
}

adv4=$(replies "> 224.0.0.106  *mrdisc advert" "> 224.0.0.2  *mrdisc solicit")
adv6=$(replies "> ff02::6a  *mrdisc advert"    "> ff02::2  *mrdisc solicit")
term4=$(frames "> 224.0.0.106  *mrdisc term"   | grep -c .)
term6=$(frames "> ff02::6a  *mrdisc term"      | grep -c .)
other=$(grep "mrdisc advert" "/tmp/$NM/ctrl" | grep -vc "interval 4$")
echo " => IPv4 advertisements, total and solicited: $adv4, expected >= 4 and 1"
echo " => IPv6 advertisements, total and solicited: $adv6, expected >= 4 and 1"
echo " => $term4 IPv4 and $term6 IPv6 terminations, expected 2 and 2"
echo " => $other advertisements with another interval than 4, expected 0"

[ "${adv4% *}" -ge 4 ] && [ "${adv4#* }" -eq 1 ] && \
[ "${adv6% *}" -ge 4 ] && [ "${adv6#* }" -eq 1 ] && \
[ "$term4" -eq 2 ] && [ "$term6" -eq 2 ] && [ "$other" -eq 0 ] && OK
FAIL
