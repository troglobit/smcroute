/* Multicast Router Discovery Protocol, RFC4286 (IPv4 only)
 *
 * Copyright (C) 2017-2026  Joachim Wiberg <troglobit@gmail.com>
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

#ifndef SMCROUTE_MRDISC_H_
#define SMCROUTE_MRDISC_H_

#include "config.h"
#include <stddef.h>
#include <stdint.h>
#define MRDISC_INTERVAL_DEFAULT 20

/* Message types, RFC 4286 §3, as offsets from the first of each family */
#define MRD_IGMP	0x30
#define MRD_ICMP6	151
enum { ADVERT, SOLICIT, TERM };

struct iface;

#ifdef ENABLE_MRDISC
int  mrdisc_init       (int interval);
void mrdisc_exit       (void);

int  mrdisc_register   (struct iface *iface, int family);
int  mrdisc_deregister (struct iface *iface, int family);

void mrdisc_recv       (int ifindex, const uint8_t *buf, size_t len);
void mrdisc_recv6      (int ifindex, const uint8_t *buf, size_t len);
#else
static inline int  mrdisc_init       (int interval)                    { (void)interval; return 0; }
static inline void mrdisc_exit       (void)                            { }

static inline int  mrdisc_register   (struct iface *iface, int family) { (void)iface; (void)family; return 0; }
static inline int  mrdisc_deregister (struct iface *iface, int family) { (void)iface; (void)family; return 0; }

static inline void mrdisc_recv       (int ifindex, const uint8_t *buf, size_t len) { (void)ifindex; (void)buf; (void)len; }
static inline void mrdisc_recv6      (int ifindex, const uint8_t *buf, size_t len) { (void)ifindex; (void)buf; (void)len; }
#endif

#endif /* SMCROUTE_MRDISC_H_ */
