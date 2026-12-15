#!/bin/sh
# Verifies the -e script runs at startup and reload, also with -p USER
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating script ..."
cat <<EOS > "/tmp/$NM/script"
#!/bin/sh
echo "\$1 \$(id -u)" >> "/tmp/$NM/script.log"
EOS
chmod 755 "/tmp/$NM/script"
touch "/tmp/$NM/conf"

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -e "/tmp/$NM/script" -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1
../src/smcroutectl -u "/tmp/$NM/sock" reload
sleep 1
cat "/tmp/$NM/script.log"
[ "$(grep -c '^reload 0$' "/tmp/$NM/script.log")" -eq 2 ] || FAIL "Expected two reload actions as root"
kill "$(cat "/tmp/$NM/pid")"
sleep 1

../src/smcrouted -h | grep -q -- "-p USER" || OK
chmod 777 "/tmp/$NM"
: > "/tmp/$NM/script.log"
chmod 666 "/tmp/$NM/script.log"

print "Starting smcrouted -p nobody ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -p nobody -e "/tmp/$NM/script" -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1
cat "/tmp/$NM/script.log"
grep -q "^reload $(id -u nobody)$" "/tmp/$NM/script.log" || FAIL "No reload action as nobody at startup"

OK
