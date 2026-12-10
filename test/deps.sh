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

for cmd in unshare nsenter ip bridge ping tshark; do
    command -v $cmd >/dev/null && continue
    missing "Cannot find $cmd, required by the tests."
    rc=1
done

if [ $rc -eq 0 ]; then
    if ! unshare -mrun --map-auto true 2>/dev/null; then
	missing "Cannot create user namespaces with unshare, required by the tests." \
		"On Ubuntu: sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0"
	rc=1
    elif ! unshare -mrun --map-auto tshark -D >/dev/null 2>&1; then
	missing "tshark cannot capture in a user namespace, required by the tests." \
		"dumpcap must be executable by all.  On Debian and Ubuntu:" \
		"sudo dpkg-reconfigure wireshark-common, and answer No"
	rc=1
    fi
fi

for cmd in mreceive python3 valgrind iptables; do
    command -v $cmd >/dev/null && continue
    if [ $cmd = mreceive ]; then
	missing "Cannot find $cmd, some tests will be skipped." \
		"It is part of mtools, https://github.com/troglobit/mtools"
    else
	missing "Cannot find $cmd, some tests will be skipped."
    fi
done

if ! grep -q ip_gre /proc/modules 2>/dev/null; then
    missing "Kernel module ip_gre is not loaded, gre.sh will be skipped." \
	    "sudo modprobe ip_gre"
fi

exit $rc
