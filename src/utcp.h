/*
    utcp.h -- Userspace TCP
    Copyright (C) 2014 Guus Sliepen <guus@tinc-vpn.org>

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

#ifndef UTCP_H
#define UTCP_H

#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
// TODO: Windows
#include <sys/time.h>

/* utcp_recv() fails with EBADMSG for data that is not a UTCP segment. */
#ifndef EBADMSG
#define EBADMSG         104
#endif

#ifndef UTCP_INTERNAL
struct utcp {
	void *priv;
};

struct utcp_connection {
	void *priv;
	struct utcp *const utcp;
	const uint32_t flags;
};
#else
struct utcp;
struct utcp_connection;
#endif

#define UTCP_SHUT_RD 0
#define UTCP_SHUT_WR 1
#define UTCP_SHUT_RDWR 2

#define UTCP_ORDERED 1
#define UTCP_RELIABLE 2
#define UTCP_FRAMED 4
#define UTCP_DROP_LATE 8
#define UTCP_NO_PARTIAL 16

#define UTCP_TCP 3
#define UTCP_UDP 0
#define UTCP_CHANGEABLE_FLAGS 0x18U

typedef bool (*utcp_listen_t)(struct utcp *utcp, uint16_t port);
typedef void (*utcp_accept_t)(struct utcp_connection *utcp_connection, uint16_t port);
typedef void (*utcp_retransmit_t)(struct utcp_connection *connection);

typedef ssize_t (*utcp_send_t)(struct utcp *utcp, const void *data, size_t len);
typedef ssize_t (*utcp_recv_t)(struct utcp_connection *connection, const void *data, size_t len);

typedef void (*utcp_poll_t)(struct utcp_connection *connection, size_t len);

/* Random source owned by whoever creates the utcp instance. Returns a value in [0, max), max > 0.
   utcp uses it for ephemeral source ports and initial sequence numbers; it never calls rand().
   It is called synchronously from utcp_connect*() and utcp_recv(), under the caller's own locking. */
typedef uint32_t (*utcp_random_t)(struct utcp *utcp, uint32_t max);

struct utcp *utcp_init(utcp_accept_t accept, utcp_listen_t listen, utcp_send_t send, utcp_random_t random, void *priv);
void utcp_exit(struct utcp *utcp);

struct utcp_connection *utcp_connect_ex(struct utcp *utcp, uint16_t port, utcp_recv_t recv, void *priv, uint32_t flags);
struct utcp_connection *utcp_connect(struct utcp *utcp, uint16_t port, utcp_recv_t recv, void *priv);
void utcp_accept(struct utcp_connection *utcp, utcp_recv_t recv, void *priv);
ssize_t utcp_send(struct utcp_connection *connection, const void *data, size_t len);
ssize_t utcp_recv(struct utcp *utcp, const void *data, size_t len);
int utcp_close(struct utcp_connection *connection);
int utcp_abort(struct utcp_connection *connection);
int utcp_shutdown(struct utcp_connection *connection, int how);
struct timespec utcp_timeout(struct utcp *utcp);
void utcp_set_recv_cb(struct utcp_connection *connection, utcp_recv_t recv);
void utcp_set_poll_cb(struct utcp_connection *connection, utcp_poll_t poll);
void utcp_set_accept_cb(struct utcp *utcp, utcp_accept_t accept, utcp_listen_t listen);
bool utcp_is_active(struct utcp *utcp);
void utcp_reset_all_connections(struct utcp *utcp);

// Global socket options

int utcp_get_user_timeout(struct utcp *utcp);
void utcp_set_user_timeout(struct utcp *utcp, int seconds);

uint16_t utcp_get_mtu(struct utcp *utcp);
uint16_t utcp_get_mss(struct utcp *utcp);
/* Number of live connections: not CLOSED, not reapable (closed or aborted by the owner) and not detached.
   Only those can still send or receive for their port pair. */
size_t utcp_get_live_connection_count(const struct utcp *utcp);
/* Meshlink callers hold mesh->mutex. Grow reallocs the packet buffer; shrink
   keeps it. A failed grow leaves the previous MTU. On increase, a reliable
   connection whose cwnd is below 2*mss is raised to that. On decrease, reliable
   connections with unacked data rewind snd.nxt to snd.una.
   A call from inside ack() or fast_retransmit() is applied after that send
   returns, so the packet buffer those functions still hold is not freed and
   snd.nxt is not rewound mid-send. */
void utcp_set_mtu(struct utcp *utcp, uint16_t mtu);
/* Fired after a set actually changes the MTU, including a deferred one. */
void utcp_set_mtu_applied_cb(struct utcp *utcp, void (*cb)(struct utcp *utcp));
/* True when a set is waiting for ack()/fast_retransmit() to return. */
bool utcp_mtu_change_pending(const struct utcp *utcp);
/* Send callback grows the MTU mid-ack. False if the second segment uses a freed buffer. */
bool utcp_mtu_reentry_unit(void);

/* The path to the peer works again (a new key). Resets the backoff and the
   connection timeouts, and retransmits unacknowledged data at the next
   utcp_timeout(), whether or not the timer is due by then. */
void utcp_reset_timers(struct utcp *utcp);

/* The peer went away (offline) or is reachable again. On a return, every connection
   with unacknowledged data retransmits it in this call, with the backoff reset. */
void utcp_offline(struct utcp *utcp, bool offline);
void utcp_set_retransmit_cb(struct utcp *utcp, utcp_retransmit_t retransmit);
bool utcp_connection_established(const struct utcp_connection *c);

// Per-socket options

size_t utcp_get_sndbuf(struct utcp_connection *connection);
void utcp_set_sndbuf(struct utcp_connection *connection, void *buf, size_t size);
size_t utcp_get_sndbuf_free(struct utcp_connection *connection);

size_t utcp_get_rcvbuf(struct utcp_connection *connection);
void utcp_set_rcvbuf(struct utcp_connection *connection, void *buf, size_t size);
size_t utcp_get_rcvbuf_free(struct utcp_connection *connection);

size_t utcp_get_sendq(struct utcp_connection *connection);
size_t utcp_get_recvq(struct utcp_connection *connection);

void utcp_set_timeout(struct utcp_connection *connection, int seconds);

bool utcp_get_nodelay(struct utcp_connection *connection);
void utcp_set_nodelay(struct utcp_connection *connection, bool nodelay);

bool utcp_get_keepalive(struct utcp_connection *connection);
void utcp_set_keepalive(struct utcp_connection *connection, bool keepalive);

size_t utcp_get_outq(struct utcp_connection *connection);

void utcp_expect_data(struct utcp_connection *connection, bool expect);

void utcp_set_flags(struct utcp_connection *connection, uint32_t flags);

// Completely global options

void utcp_set_clock_granularity(long granularity);

#endif
