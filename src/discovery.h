#ifndef MESHLINK_DISCOVERY_H
#define MESHLINK_DISCOVERY_H

/*
    discovery.h -- header for discovery.c
    Copyright (C) 2014-2021 Guus Sliepen <guus@meshlink.io>

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include <stdbool.h>
#include <stdint.h>

#include "sockaddr.h"

bool discovery_start(meshlink_handle_t *mesh);
void discovery_stop(meshlink_handle_t *mesh);
void discovery_refresh(meshlink_handle_t *mesh);
void scan_ifaddrs(meshlink_handle_t *mesh);

/// Arm one 200ms mDNS query when a peer we would dial has no current LAN presence.
/** Resets the same timer. A stored recent[] address does not suppress it. */
void discovery_consider_lan_query(meshlink_handle_t *mesh);

/// Apply one parsed mDNS response: learn from as the address of node name.
/** A node whose key is known is learned only when fingerprint is that key's
 *  fingerprint. Returns true when the address was learned. */
bool discovery_handle_response(meshlink_handle_t *mesh, const char *name, const char *fingerprint, const sockaddr_t *from, uint16_t port);

/// True once the first interface scan since discovery_start has finished (the baseline).
bool discovery_baseline_ready(const meshlink_handle_t *mesh);

/// Apply one interface change as a scan would find it, and end the batch.
void discovery_change_iface(meshlink_handle_t *mesh, int index, bool up);

#endif
