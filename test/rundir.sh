#!/bin/sh
# Verifies the default PID file and socket in RUNSTATEDIR/IDENT/, owned
# by the -p USER, which can remove them at exit
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

../src/smcrouted -h | grep -q -- "-p USER" || SKIP "smcrouted built without libcap"
sock=$(../src/smcrouted -i rundir -h | awk '/rundir\/sock/ { print $NF }')
dir=$(dirname "$sock")
run=$(dirname "$dir")
[ -d "$run" ] || SKIP "$run does not exist"
mount -t tmpfs tmpfs "$run" || SKIP "cannot mount tmpfs on $run"

ip link set lo up
touch "/tmp/$NM/conf"

print "Starting smcrouted -i rundir -p nobody ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -i rundir -p nobody -l debug &
sleep 1

ls -la "$dir"
[ "$(stat -c %U "$dir")" = "nobody" ] || FAIL "$dir not owned by nobody"
[ -S "$dir/sock" ] || FAIL "No socket $dir/sock"
[ -f "$dir/pid" ] || FAIL "No PID file $dir/pid"
../src/smcroutectl -i rundir show interfaces >/dev/null || FAIL "smcroutectl -i rundir cannot connect"

print "Stopping smcrouted ..."
kill "$(cat "$dir/pid")"
sleep 1
ls -la "$dir"
[ -e "$dir/sock" ] && FAIL "Socket left after exit"
[ -e "$dir/pid" ] && FAIL "PID file left after exit"

OK
