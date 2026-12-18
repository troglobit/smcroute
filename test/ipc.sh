#!/bin/sh
# Verifies the IPC socket of smcrouted

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
ip link add a1 type dummy
ip link set a1 multicast on
ip link set a1 up
ip addr add 10.0.0.1/24 dev a1
ip -br a

print "Starting smcrouted with umask 0 ..."
touch "/tmp/$NM/conf"
(umask 0; exec ../src/smcrouted -f "/tmp/$NM/conf" -n -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock") &
sleep 1

print "Verifying mode of the IPC socket ..."
mode=$(stat -c %a "/tmp/$NM/sock")
ls -l "/tmp/$NM/sock"
[ "$mode" = "660" ] || FAIL "IPC socket has mode $mode, expected 660"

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
