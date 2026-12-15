/* IGMP/MLD proxying, RFC 4605
 *
 * Copyright (C) 2026  Joachim Wiberg <troglobit@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301 USA
 */

#ifndef SMCROUTE_PROXY_H_
#define SMCROUTE_PROXY_H_

#include "config.h"

#include "inet.h"
#include "show.h"

struct iface;
struct mroute;
struct phyint;

/*
 * Host protocol generation, shared by IGMP and MLD:
 * 1 = IGMPv1, 2 = IGMPv2 and MLDv1, 3 = IGMPv3 and MLDv2
 */

#ifdef ENABLE_PROXY
void proxy_conf_reset(void);
int  proxy_conf      (const char *keyword, const char *arg);
int  proxy_conf_phyint(struct phyint *opt, const char *keyword, const char *arg);
int  proxy_filter    (const char *ifname, inet_addr_t *group, int len, int deny);
void proxy_reload_end(void);
void proxy_exit      (void);

void proxy_sync      (struct iface *iface);
int  proxy_role      (struct iface *iface);
int  proxy_oifs      (struct mroute *kern);
void proxy_topology  (int bridge, int port);

void proxy_query     (struct iface *iface, inet_addr_t *src, inet_addr_t *group, int mrt, int gen);
void proxy_report    (struct iface *iface, inet_addr_t *src, inet_addr_t *group, int gen);
void proxy_include   (struct iface *iface, inet_addr_t *src, inet_addr_t *group, inet_addr_t *srcs, int num);
void proxy_block     (struct iface *iface, inet_addr_t *src, inet_addr_t *group, inet_addr_t *srcs, int num);
void proxy_leave     (struct iface *iface, inet_addr_t *src, inet_addr_t *group, int gen);

int  proxy_show      (int sd, enum show_mode mode);
int  proxy_show_querier(int sd, enum show_mode mode);
#else
#define proxy_conf_reset()
#define proxy_conf(keyword, arg) 0
#define proxy_conf_phyint(opt, keyword, arg) 0
#define proxy_filter(ifname, group, len, deny) ((void)(ifname), errno = ENOTSUP, -1)
#define proxy_reload_end()
#define proxy_exit()
#define proxy_sync(iface)
static inline int  proxy_oifs(struct mroute *kern)       { (void)kern; return 0; }
static inline void proxy_topology(int bridge, int port) { (void)bridge; (void)port; }
#define proxy_show(sd, mode)    1
#define proxy_show_querier(sd, mode) 1
#endif

#endif /* SMCROUTE_PROXY_H_ */
