#!/bin/sh
# Batch stdin can contain an empty C string.  The next command still runs.
output=$(printf '\0\nversion\n' | ../src/smcroutectl -b) || exit 1
echo "$output" | grep -q 'SMCRoute v'
