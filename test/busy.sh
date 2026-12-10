#!/bin/sh
# Verifies that a second smcrouted on the same multicast routing table
# exits with EX_UNAVAILABLE instead of running without a routing socket.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
topo basic

print "Starting smcrouted ..."
../src/smcrouted -f /dev/null -n -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

print "Starting a second smcrouted ..."
../src/smcrouted -f /dev/null -n -i second -P "/tmp/$NM/pid2" -u "/tmp/$NM/sock2"
rc=$?
echo " => exit code $rc, expected 69"

# shellcheck disable=SC2086
[ $rc -eq 69 ] && OK
FAIL
