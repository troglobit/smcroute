#!/bin/sh
# Checks the tools the tests need, before the tests run.  Without the
# required ones every test fails, without the optional ones some skip.

rc=0

missing()
{
    echo "*** $1"
    shift
    for line in "$@"; do
	echo "    $line"
    done
}

for cmd in unshare nsenter ip bridge ping; do
    command -v $cmd >/dev/null && continue
    missing "Cannot find $cmd, required by the tests."
    rc=1
done

for cmd in msend mreceive mprobe; do
    command -v $cmd >/dev/null && continue
    missing "Cannot find $cmd, required by the tests." \
	    "It is part of mtools v3.3 or later, https://github.com/troglobit/mtools"
    rc=1
done

if [ $rc -eq 0 ]; then
    if ! unshare -mrun --map-auto true 2>/dev/null; then
	missing "Cannot create user namespaces with unshare, required by the tests." \
		"On Ubuntu: sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0"
	rc=1
    fi
fi

for cmd in jq valgrind iptables socat; do
    command -v $cmd >/dev/null && continue
    missing "Cannot find $cmd, some tests will be skipped."
done

if ! grep -q ip_gre /proc/modules 2>/dev/null; then
    missing "Kernel module ip_gre is not loaded, gre.sh will be skipped." \
	    "sudo modprobe ip_gre"
fi

exit $rc
