#!/bin/sh
# Verifies the IPC socket of smcrouted

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
ip link add a1 type dummy
ip link set a1 multicast on
ip link set a1 up
ip addr add 10.0.0.1/24 dev a1
ip link add a2 type dummy
ip link set a2 multicast on up
ip addr add 20.0.0.1/24 dev a2
ip -br a

print "Starting smcrouted with umask 0 ..."
touch "/tmp/$NM/conf"
(umask 0; exec ../src/smcrouted -f "/tmp/$NM/conf" -n -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock") &
sleep 1

print "Verifying mode of the IPC socket ..."
mode=$(stat -c %a "/tmp/$NM/sock")
ls -l "/tmp/$NM/sock"
[ "$mode" = "660" ] || FAIL "IPC socket has mode $mode, expected 660"

ctl()
{
    ../src/smcroutectl -pu "/tmp/$NM/sock" "$@"
}

print "Checking command errors and route state ..."
rc=0
ctl add a1 232.1.2.3 a2 lo > "/tmp/$NM/reply" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || FAIL "Expected rejection, got $rc"
grep -Fq 'outbound lo' "/tmp/$NM/reply" || FAIL "Missing outbound diagnostic"
ctl show > "/tmp/$NM/routes" || FAIL "Cannot read routes"
if grep -Fq '232.1.2.3' "/tmp/$NM/routes"; then
    FAIL "Rejected route was installed"
fi
ctl add a1 232.1.2.3 a2 || FAIL "Valid route failed"
ctl show | grep -Fq '232.1.2.3' || FAIL "Accepted route is missing"

rc=0
ctl remove a1 225.9.9.9 > "/tmp/$NM/reply" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || FAIL "Expected missing-route rejection, got $rc"
grep -Fq 'No configured route for group 225.9.9.9' "/tmp/$NM/reply" || FAIL "Missing route diagnostic"

ctl add a1 225.1.2.4 a2 future0 || FAIL "Route with missing outbound was rejected"
ctl show | grep -Eq '225[.]1[.]2[.]4.*a2' || FAIL "Available outbound was omitted"
ctl show pending | grep -Eq '225[.]1[.]2[.]4.*future0' || FAIL "Missing outbound was not queued"
ip link add future0 type dummy
ip link set future0 multicast on up
ip addr add 30.0.0.1/24 dev future0
for _ in 1 2 3 4 5; do
    ctl show | grep -Eq '225[.]1[.]2[.]4.*future0' && break
    sleep 1
done
ctl show | grep -Eq '225[.]1[.]2[.]4.*future0' || FAIL "New outbound did not activate"
ctl show pending | grep -q '^No pending' || FAIL "Activated route still pending"

command -v socat >/dev/null || OK "Cannot find socat, skipping the client tests."

alive()
{
    timeout 3 ../src/smcroutectl -u "/tmp/$NM/sock" show interfaces >/dev/null || FAIL "$1"
}

print "Verifying an idle client does not stall smcrouted ..."
sleep 5 | socat - "UNIX-CONNECT:/tmp/$NM/sock" &
echo $! >> "/tmp/$NM/PIDs"
sleep 0.5
alive "smcrouted stalled by an idle client"

print "Verifying a message with length zero is dropped ..."
printf '\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0' | socat - "UNIX-CONNECT:/tmp/$NM/sock"
alive "smcrouted does not answer after a message with length zero"

# struct ipc_msg, little endian: len 16, cmd 's', count 0
print "Verifying a client that closes before the reply ..."
printf '\020\0\0\0\0\0\0\0s\0\0\0\0\0\0\0' | socat -u - "UNIX-CONNECT:/tmp/$NM/sock"
sleep 0.5
alive "smcrouted does not answer after a client closed early"

OK
