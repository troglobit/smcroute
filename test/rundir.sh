#!/bin/sh
# Verifies the default PID file and socket in RUNSTATEDIR/IDENT/, owned
# by the -p USER, which can remove them at exit
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

../src/smcrouted -h | grep -q -- "-p USER" || SKIP "smcrouted built without libcap"
command -v setpriv >/dev/null || SKIP "setpriv missing"
sock=$(../src/smcrouted -i rundir -h | awk '/rundir\/sock/ { print $NF }')
dir=$(dirname "$sock")
run=$(dirname "$dir")
if [ -d "$run" ]; then
    mount -t tmpfs tmpfs "$run" || SKIP "cannot mount tmpfs on $run"
else
    # E.g., /usr/local/var/run, overlay the closest existing parent
    top=$(dirname "$run")
    while [ ! -d "$top" ]; do top=$(dirname "$top"); done
    mkdir -p "/tmp/$NM/upper" "/tmp/$NM/work"
    mount -t overlay overlay -o "lowerdir=$top,upperdir=/tmp/$NM/upper,workdir=/tmp/$NM/work" "$top" \
	|| SKIP "cannot mount overlay on $top"
    mkdir -p "$run"
fi

# E.g., distcheck, with the prefix in a home directory
setpriv --reuid="$(id -u nobody)" --regid="$(id -g nobody)" --clear-groups test -x "$run" \
    || SKIP "nobody cannot reach $run"

ip link set lo up
touch "/tmp/$NM/conf"

# Like smcroute.service, without CAP_DAC_OVERRIDE
print "Starting smcrouted -i rundir -p nobody ..."
setpriv --bounding-set -dac_override \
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
