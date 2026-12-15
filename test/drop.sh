#!/bin/sh
# Verifies -p USER, smcrouted must not run as root when the drop fails

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

../src/smcrouted -h | grep -q -- "-p USER" || SKIP "smcrouted built without libcap"
check_dep unshare -rn true

ip link set lo up
touch "/tmp/$NM/conf"

print "Starting smcrouted -p nobody ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -p nobody -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" \
		 >"/tmp/$NM/log" 2>&1 &
sleep 1

ls -l "/tmp/$NM/"
uid=$(awk '/^Uid:/ { print $2 }' "/proc/$(cat "/tmp/$NM/pid")/status")
[ "$uid" = "$(id -u nobody)" ] || FAIL "smcrouted runs with UID $uid"
[ "$(stat -c %U "/tmp/$NM/sock")" = "nobody" ] || FAIL "IPC socket not owned by nobody"

# CAP_NET_ADMIN and CAP_NET_RAW
caps=$(awk '/^CapEff:/ { print $2 }' "/proc/$(cat "/tmp/$NM/pid")/status")
[ "$caps" = "0000000000003000" ] || FAIL "smcrouted has capabilities $caps"

print "Reloading, the Router Alert option needs CAP_NET_RAW ..."
../src/smcroutectl -u "/tmp/$NM/sock" reload
sleep 1
cat "/tmp/$NM/log"
grep -q "Router Alert" "/tmp/$NM/log" && FAIL "Failed setting Router Alert after dropping root"

# In a nested user namespace only root is mapped, setgid() fails
print "Starting smcrouted -p nobody, where the drop fails ..."
unshare -rn ../src/smcrouted -f "/tmp/$NM/conf" -n -p nobody -P "/tmp/$NM/pid2" -l debug -u "/tmp/$NM/sock2" &
pid=$!
sleep 1
kill -0 $pid 2>/dev/null && FAIL "smcrouted still running after failing to drop privileges"

OK
