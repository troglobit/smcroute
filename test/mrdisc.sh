#!/bin/sh
# Verifies multicast router discovery, RFC 4286, for IPv4 and IPv6:
# periodic advertisements, an advertisement in reply to a solicitation,
# and a termination when the mrdisc flag is removed and when smcrouted
# stops.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"
check_dep python3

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

CTRL=$(capture "$LAN" "/tmp/$NM/ctrl.pcap" "igmp or ip6")
sleep 1

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" -m 4 &
SMCROUTED=$!

print "Waiting for two advertisements, 4 sec apart ..."
sleep 5

print "Soliciting from the host ..."
nsenter --net="$LAN" -- python3 - <<EOF
import socket, struct

def csum(data):
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff

msg = bytes([0x31, 0, 0, 0, 0, 0, 0, 0])
msg = msg[:2] + struct.pack("!H", csum(msg)) + msg[4:]
sd = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IGMP)
sd.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("20.0.0.10"))
sd.sendto(msg, ("224.0.0.2", 0))

sd = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
sd.sendto(bytes([152, 0, 0, 0, 0, 0, 0, 0]), ("ff02::2", 0, 0, socket.if_nametoindex("eth0")))
EOF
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
sleep 1

print "Analyzing ..."
tshark -r "/tmp/$NM/ctrl.pcap" 2>/dev/null

# Epoch time of all frames matching a display filter
frames()
{
    tshark -n -r "/tmp/$NM/ctrl.pcap" -Y "$1" -T fields -e frame.time_epoch 2>/dev/null
}

# Number of advertisements, and of them within 0.5 sec after the solicitation
replies()
{
    sol=$(frames "$2" | head -1)
    frames "$1" | awk -v sol="$sol" '
        sol != "" && $1 >= sol && $1 - sol < 0.5 { n++ }
        END { print NR, n + 0 }'
}

adv4=$(replies "igmp.type == 0x30 && ip.dst == 224.0.0.106"   "igmp.type == 0x31")
adv6=$(replies "icmpv6.type == 151 && ipv6.dst == ff02::6a"   "icmpv6.type == 152")
term4=$(frames "igmp.type == 0x32 && ip.dst == 224.0.0.106"   | grep -c .)
term6=$(frames "icmpv6.type == 153 && ipv6.dst == ff02::6a"   | grep -c .)
echo " => IPv4 advertisements, total and solicited: $adv4, expected >= 4 and 1"
echo " => IPv6 advertisements, total and solicited: $adv6, expected >= 4 and 1"
echo " => $term4 IPv4 and $term6 IPv6 terminations, expected 2 and 2"

[ "${adv4% *}" -ge 4 ] && [ "${adv4#* }" -eq 1 ] && \
[ "${adv6% *}" -ge 4 ] && [ "${adv6#* }" -eq 1 ] && \
[ "$term4" -eq 2 ] && [ "$term6" -eq 2 ] && OK
FAIL
