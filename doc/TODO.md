
BSD route-socket equivalent of the Linux netlink listener
---------------------------------------------------------

`src/ifevent_nl.c` wakes `smcrouted` on `RTM_NEWLINK`/`RTM_DELLINK`
events so pending mroute/mgroup directives activate automatically when
their interface arrives.  BSD systems currently fall through to
`src/ifevent_stub.c` (no-op) and depend on `SIGHUP`/`smcroutectl reload`
to pick up new interfaces.

A `src/ifevent_route.c` using `PF_ROUTE` / `RTM_IFINFO` / `RTM_NEWADDR`
on BSD would slot into the existing automake conditional
(`HAVE_NETLINK` becomes the misnomer; rename to `HAVE_IFEVENT` and
gate it as `case $host_os in linux*|*bsd*) ...`).  The callback just
needs to invoke `iface_update()` and `pending_drain()` — same as the
Linux side.


Support for filtering based on source ADDRESS/LEN
-------------------------------------------------

When setting up a (*,G/LEN) route it may be necessary to filter out some
senders of multicast.  The following is a suggestion for how that might
look, notice the omitted `source` argument:

    mroute from eth0 except 192.168.1.0/24 group 225.1.2.0/24 to eth1 eth2

Filtering multiple sources:

    mroute from eth0 except 192.168.1.0/24,192.168.2.3 group 225.1.2.0/24 to eth1 eth2

This is sometimes also referred to as Administrative Scoping (RFC2365).


IGMP/MLD proxy, remaining work
------------------------------

The proxy, `phyint IFNAME upstream|downstream`, covers what igmpproxy
and mcproxy do for most setups.  Left for later:

  - EXCLUDE mode source lists are ignored, RFC 5790 lightweight
    semantics.  Full RFC 3376 §6.4 state (EXCLUDE with sources, and
    group-and-source specific queries) would need a per-group filter
    on the upstream that the kernel can express with setsourcefilter()
    already, so the merge in `upstream_sync()` is the place to start
  - One upstream interface per daemon.  mcproxy allows several, each
    with a set of groups; a `proxy` directive mapping group ranges to
    upstreams would be the natural syntax, with `proxy_oifs()` picking
    the upstream per entry instead of the global `upstream`
  - The IGMP/MLD version to start querying with is always the latest,
    with fallback per link and per group when older hosts appear.  A
    per-interface `phyint` option, `igmpv2`/`mldv1`, would let hosts
    that choke on v3 queries be served from the start
  - A non-querier keeps its own timers.  RFC 3376 §6.2.1 has it adopt
    the elected querier's QQI and QRV from the QQIC and QRV fields of
    its queries, `proxy_query()` gets the whole query so the fields are
    there to parse
  - Only tested on Linux.  Proxy queries from 0.0.0.0/:: need the Linux
    packet socket, the topology query needs the netlink listener, both
    are left out on other systems.  The receive path uses IP_PKTINFO
    with an IP_RECVIF fallback written but untested, and the sticky
    IPV6_HOPOPTS Router Alert needs CAP_NET_RAW at init on Linux


[igmpproxy]: https://github.com/pali/igmpproxy
[mcproxy]:   https://github.com/mcproxy/mcproxy
[RFC4605]:   https://www.ietf.org/rfc/rfc4605.txt
