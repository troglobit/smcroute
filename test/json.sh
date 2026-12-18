#!/bin/sh
# Verifies `smcroutectl -j` emits valid JSON for every show subcommand,
# and that the documented fields are present.
#set -x

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

check_dep jq

CTL="../src/smcroutectl -u /tmp/$NM/sock"

# Verify that the output is JSON and that the jq filter is true for it
check_json()
{
	label=$1
	output=$2
	filter=$3

	echo "--- $label ---"
	echo "$output"
	echo "$output" | jq -e . >/dev/null \
		|| FAIL "$label: output is not valid JSON"
	echo "$output" | jq -e "$filter" >/dev/null \
		|| FAIL "$label: $filter"
}

print "Creating world ..."
ip link add a1 type dummy; ip link set a1 multicast on; ip link set a1 up
ip addr add 10.0.0.1/24 dev a1
ip link add a2 type dummy; ip link set a2 multicast on; ip link set a2 up
ip addr add 20.0.0.1/24 dev a2

print "Creating config ..."
cat <<EOF > "/tmp/$NM/conf"
phyint a1 enable upstream
phyint a2 enable downstream ttl-threshold 3 query-interval 30

mgroup from a1 group 225.1.1.1
mroute from a1 group 225.3.3.3 to a2
mroute from a1 source 10.0.0.5 group 225.4.4.4 to a2
mroute from wg0 group 239.5.5.5 to a2
EOF
cat "/tmp/$NM/conf"

print "Starting smcrouted ..."
../src/smcrouted -f "/tmp/$NM/conf" -n -P "/tmp/$NM/pid" -u "/tmp/$NM/sock" &
sleep 1

print "Validating JSON output for each show subcommand ..."

check_json "show interfaces" \
	"$($CTL -j show interfaces)" \
	'any(.interfaces[]; .name == "a1" and .vif == 0 and ."ttl-threshold" == 1 and .mrdisc == false
	     and .igmp.enabled and .igmp.version == null and .igmp."query-interval" == null)
	 and any(.interfaces[]; .name == "a2" and ."ttl-threshold" == 3
	     and .igmp."query-interval" == 30 and .mld."query-interval" == 30)'

check_json "show groups" \
	"$($CTL -j show groups)" \
	'any(.groups.conf[]; .group == "225.1.1.1" and .iif == "a1")'

check_json "show routes" \
	"$($CTL -j show routes)" \
	'any(.routes.asm[]; .group == "225.3.3.3" and .iif == "a1" and .oifs == ["a2"])
	 and any(.routes.ssm[]; .group == "225.4.4.4" and .source == "10.0.0.5" and .packets == 0 and .bytes == 0
	         and ."wrong-if" == 0)'

if [ -n "$PROXY" ]; then
	check_json "show members" \
	"$($CTL -j show members)" \
	'any(.members.interfaces[]; .name == "a2" and .role == "downstream" and ."igmp-querier" == "20.0.0.1")
	 and .members.groups == []'
	check_json "show querier" \
	"$($CTL -j show querier)" \
	'any(.querier[]; .interface == "a2" and .family == "ipv4" and .state == "up" and .querier == "20.0.0.1"
	     and .interval == 30 and .version == 3 and has("timeout") and .timeout == null)'
else
	print "Built without proxy support, skipping show members and show querier"
fi
check_json "show pending" \
	"$($CTL -j show pending)" \
	'any(.pending[]; .iif == "wg0" and .group == "239.5.5.5" and .oifs == ["a2"])'

check_json "show (default = routes)" \
	"$($CTL -j show)" \
	'.routes | has("asm") and has("ssm") and has("kernel")'

OK
