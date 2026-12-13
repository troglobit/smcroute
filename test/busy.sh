#!/bin/sh
# Verifies that a second smcrouted on the same multicast routing table
# exits with EX_UNAVAILABLE instead of running without a routing socket,
# and that it runs with the other one when only the IPv4 or the IPv6
# routing socket is taken.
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
[ $rc -eq 69 ] || FAIL

kill "$(cat "/tmp/$NM/pid")"
sleep 1

for family in 4 6; do
    print "Starting smcrouted with the IPv$family routing socket taken ..."
    ./mrthold $family 4 &
    echo $! >> "/tmp/$NM/PIDs"
    sleep 1

    echo "phyint a1 enable" > "/tmp/$NM/conf"
    timeout 2 ../src/smcrouted -f "/tmp/$NM/conf" -n -N -i second -P "/tmp/$NM/pid2" -u "/tmp/$NM/sock2" \
	    2>&1 | tee "/tmp/$NM/log"
    wait
    grep -q "IPv$family multicast routing API already in use" "/tmp/$NM/log" \
	|| FAIL "No warning about IPv$family"
    grep -q "Ready, waiting" "/tmp/$NM/log" \
	|| FAIL "smcrouted did not start with only IPv$family taken"
    grep -q "Parse error" "/tmp/$NM/log" \
	&& FAIL "phyint fails with only IPv$family taken"
done

OK
