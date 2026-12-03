#ifndef MESHLINK_INTERNAL_H
#define MESHLINK_INTERNAL_H

/*
    meshlink_internal.h -- Internal parts of the public API.
    Copyright (C) 2014-2019 Guus Sliepen <guus@meshlink.io>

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

#ifdef MESHLINK_H
#error You must not include both meshlink.h and meshlink_internal.h!
#endif

#include "system.h"

#include "event.h"
#include "hash.h"
#include "meshlink.h"
#include "meshlink_queue.h"
#include "local_network.h"
#include "path_backbone_private.h"
#include "path_policy.h"
#include "sockaddr.h"
#include "sptps.h"
#include "xoshiro.h"

#include <netdb.h>
#include <pthread.h>

#define MAXSOCKETS 4    /* Probably overkill... */

/* A single datagram can only ever demote its destination and that destination's
   first hop. Anything beyond that falls back to a full node walk. */
#define ROUTE_GUARD_DEFERRED_MAX 4

struct path_probe_tap;

static const char meshlink_invitation_label[] = "MeshLink invitation";
static const char meshlink_tcp_label[] = "MeshLink TCP";
static const char meshlink_udp_label[] = "MeshLink UDP";

#define MESHLINK_CONFIG_VERSION 2
#define MESHLINK_INVITATION_VERSION 3
#define MESHLINK_BACKBONE_FILE_VERSION 1

typedef struct listen_socket_t {
	struct io_t tcp;
	struct io_t udp;
	sockaddr_t sa;
} listen_socket_t;

struct meshlink_open_params {
	char *confbase;
	char *lock_filename;
	char *appname;
	char *name;
	dev_class_t devclass;

	int netns;

	const void *key;
	size_t keylen;
	meshlink_storage_policy_t storage_policy;

	uint16_t port_range_lo;         /* Inclusive listen port range, both 0 = unconstrained */
	uint16_t port_range_hi;
};

/// Persistent unique backbone identity. The name survives node deletion; the pointer is a cache.
typedef struct backbone_identity_t {
	char *name;
	struct node_t *node;
} backbone_identity_t;

/// Required UDP relay mapping to the stored backbone. One per mesh; cameras originate.
typedef struct backbone_udp_path_t {
	struct node_t *node;
	sockaddr_t endpoint;
	address_source_t source;
	bool confirmed;
	sockaddr_t failed_endpoint;
	uint8_t unanswered;
	uint8_t establish_step;               /* Telescopic no-dest / exhausted-dest delay */
	uint64_t liveness_nonce;
	struct timespec last_authenticated_reply;
	struct timespec confirmed_at;          /* first proof of the current UDP carrier */
	timeout_t timer;                      /* due-time owner; packets admit through path_scheduler_emit_packet() */
	struct {
		sockaddr_t endpoint;
		uint64_t nonce;
		uint8_t unanswered;
		uint32_t session_id;
		uint32_t revision;
		uint32_t network_epoch;
		bool active;
		timeout_t timer;
	} cand;                               /* private candidate; does not touch the live endpoint */
} backbone_udp_path_t;

/// Device class traits
typedef struct {
	int pinginterval;
	int pingtimeout;
	int fast_retry_period;
	int maxtimeout;
	int edge_weight;
} dev_class_traits_t;

/// A handle for an instance of MeshLink.
struct meshlink_handle {
	// public members
	char *name;
	void *priv;

	// private members
	pthread_mutex_t mutex;
	event_loop_t loop;
	struct node_t *self;
	meshlink_log_cb_t log_cb;
	meshlink_log_level_t log_level;
	void *packet;

	// The most important network-related members come first
	int reachable;
	int listen_sockets;
	listen_socket_t listen_socket[MAXSOCKETS];

	meshlink_receive_cb_t receive_cb;
	meshlink_queue_t outpacketqueue;
	signal_t datafromapp;

	hash_t *node_udp_cache;

	/* One utcp_send() is one application datagram. While it is unwinding, a
	   path demotion is recorded instead of applied, so every fragment leaves
	   on the carrier the first one chose (ADR 0004). */
	unsigned route_guard_depth;
	struct node_t *route_guard_deferred[ROUTE_GUARD_DEFERRED_MAX];
	unsigned route_guard_deferred_count;
	bool route_guard_overflow;

	struct splay_tree_t *nodes;
	struct splay_tree_t *edges;

	struct list_t *connections;
	struct list_t *outgoings;
	struct list_t *submeshes;
	bool retiring_outgoing;                 /* drop_outgoing is in progress; skip recursive tick/retry */
	bool connection_policy_busy;            /* tick is on the stack; skip nested fill/setup */
	bool lan_epoch_retiring;                /* epoch advance is closing LAN sockets; no AUTH_DIRECT grace */
	struct connection_t *protocol_connection; /* META socket whose IO handler is on the stack */

	// Meta-connection-related members
	struct splay_tree_t *past_request_tree;
	timeout_t past_request_timeout;

	int connection_burst;
	int contradicting_add_edge;
	int contradicting_del_edge;
	int sleeptime;
	time_t connection_burst_time;
	time_t last_hard_try;
	time_t last_unreachable;
	unsigned network_change_redials;  /* handle_network_change() calls that ran retry() */
	timeout_t pingtimer;
	timeout_t periodictimer;

	struct connection_t *everyone;
	uint64_t prng_state[4];
	uint32_t session_id;

	int next_pit;
	int pits[10];

	// Infrequently used callbacks
	meshlink_node_status_cb_t node_status_cb;
	meshlink_node_session_cb_t node_session_cb;
	meshlink_node_status_cb_t meta_status_cb;
	meshlink_node_pmtu_cb_t node_pmtu_cb;
	meshlink_channel_listen_cb_t channel_listen_cb;
	meshlink_channel_accept_cb_t channel_accept_cb;
	meshlink_node_duplicate_cb_t node_duplicate_cb;
	meshlink_connection_try_cb_t connection_try_cb;
	meshlink_error_cb_t error_cb;
	meshlink_blacklisted_cb_t blacklisted_cb;
	meshlink_thread_status_cb_t thread_status_cb;

	// Mesh parameters
	char *appname;
	char *myport;
	uint16_t port_range_lo;         /* Runtime-only listen port range, not persisted; both 0 = unconstrained */
	uint16_t port_range_hi;

	struct ecdsa *private_key;
	struct ecdsa *invitation_key;

	dev_class_t devclass;
	backbone_identity_t backbone;
	backbone_udp_path_t backbone_udp;
	int backbone_udp_keepalive_sec;       /* Default PATH_BACKBONE_UDP_KEEPALIVE_SEC; tests may shorten */
	backbone_private_t bb_private;
	local_network_t local_network;
	meshlink_backbone_path_policy_t backbone_path_policy; /* runtime only, not stored */
	uint64_t connection_generation;      /* Never reused within this mesh, including stop/start */
	uint64_t lan_network_epoch;           /* Bumped on interface/network change; 0 is never current */
	path_probe_budget_t probe_budget;
	struct list_t *probe_queue;
	struct list_t *probe_txns;
	timeout_t probe_scheduler;
	unsigned probe_max_transactions;      /* 0 = PATH_SCHED_MAX_TRANSACTIONS */

	int invitation_timeout;

	dev_class_traits_t dev_class_traits[DEV_CLASS_COUNT];

	int netns;

	bool default_blacklist;
	bool inviter_commits_first;
	bool allow_peer_bootstrap;        /* tests only: permit non-backbone invite create/serve */

	// Configuration
	char *confbase;
	FILE *lockfile;
	void *config_key;
	char *external_address_url;
	struct list_t *invitation_addresses;
	meshlink_storage_policy_t storage_policy;
	struct node_storage_owner *storage;
	bool storage_unavailable; /* No current namespace after failed activation rollback. */
	bool main_config_pending; /* Explicit main write failed and needs an identical-call retry. */
	bool canonical_update_pending; /* Self update awaiting durable success and advertisement. */
	void (*storage_activate_probe)(int); /* Internal deterministic activation fault seam. */
	bool storage_error; /* Startup authoritative decoding failed (also across netns setup). */
	const char *conf_write_subdir;    /* NULL means "current"; join commit writes "new" */

	// Thread management
	pthread_t thread;
	pthread_cond_t cond;
	bool threadstarted;
	bool thread_in_loop;       /* worker passed discovery registration and broadcast */
	bool thread_failed;        /* worker exited before entering the loop */
	bool thread_join_claimed;  /* exactly one of start/stop joins the worker */
	unsigned thread_stop_pending; /* stop callers still owe cleanup, including join waiters */

	// mDNS discovery
	struct {
		bool enabled;
		io_t pfroute_io;
		int *ifaces;
		struct discovery_address *addresses;
		int iface_count;
		int address_count;
		io_t sockets[2];
		time_t last_update;
		uint64_t addr_set_fingerprint; /* FNV-1a of ifaces + addresses; 0 until first commit */
		bool addr_set_initialized;     /* The first scan (the baseline) has finished */
		bool change_pending;           /* An interface changed since the baseline; redial at the batch end */
		bool addr_dump_complete;       /* Linux: GETADDR dump finished; later batches may advance epoch */
		timeout_t lan_query_timeout;   /* one coalesced mDNS query when a dial target lacks presence */
		unsigned lan_query_fires;      /* times that timer called discovery_refresh */
		bool lan_query_hold;           /* discovery_stop: do not arm again until discovery_start */
#ifdef __APPLE__
		pthread_t thread;
		pthread_mutex_t stop_mutex;
		pthread_cond_t stop_cond;
		void *runloop;
		bool thread_started;
		bool joining;
		bool stopping;
		bool stopped;
#endif
	} discovery;

	// UDP relay report table
	struct list_t *relay_reports;
	timeout_t relay_report_timeout;
	struct relay_devtool_state *relay_devtool;

	// ADNS
	pthread_t adns_thread;
	pthread_cond_t adns_cond;
	meshlink_queue_t adns_queue;
	meshlink_queue_t adns_done_queue;
	signal_t adns_signal;
	uint32_t canonical_resolve_seq;       /* Monotonic cookie; 0 is never assigned */

	/* Per-mesh test witnesses. Not the route decision. */
	sockaddr_t punch_witness;
	bool punch_witness_valid;
	unsigned punch_ans_exports;
	char ans_witness_host[NI_MAXHOST];
	char ans_witness_port[16];
	bool ans_witness_rewritten;
	bool ans_witness_has_addr;

	/* Cover and devtools: records admitted probes. NULL in production. */
	struct path_probe_tap *probe_tap;
};

static inline const char *mesh_conf_write_subdir(const struct meshlink_handle *mesh) {
	return (mesh && mesh->conf_write_subdir) ? mesh->conf_write_subdir : "current";
}

/// A handle for a MeshLink node.
struct meshlink_node {
	const char *name;
	void *priv;
};

/// A handle for a node Sub-Mesh.
struct meshlink_submesh {
	const char *name;
	void *priv;
};

/// An AIO buffer.
typedef struct meshlink_aio_buffer {
	const void *data;
	int fd;
	size_t len;
	size_t done;
	union {
		meshlink_aio_cb_t buffer;
		meshlink_aio_fd_cb_t fd;
	} cb;
	void *priv;
	struct meshlink_aio_buffer *next;
} meshlink_aio_buffer_t;

/// A channel.
struct meshlink_channel {
	struct node_t *node;
	void *priv;
	bool in_callback;

	struct utcp_connection *c;
	bool demand_held;
	meshlink_aio_buffer_t *aio_send;
	meshlink_aio_buffer_t *aio_receive;
	meshlink_channel_receive_cb_t receive_cb;
	meshlink_channel_poll_cb_t poll_cb;
};

/// Header for data packets routed between nodes
typedef struct meshlink_packethdr {
	uint8_t destination[16];
	uint8_t source[16];
} __attribute__((__packed__)) meshlink_packethdr_t;

void meshlink_send_from_queue(event_loop_t *loop, void *mesh);
void update_node_status(meshlink_handle_t *mesh, struct node_t *n);
void update_node_pmtu(meshlink_handle_t *mesh, struct node_t *n);
/* Caller holds mesh->mutex. Current UTCP MTU for the active carrier, or the floor. */
uint16_t channel_compute_mtu(struct meshlink_handle *mesh, const struct node_t *n);
/* Caller holds mesh->mutex. No-op without a UTCP instance or when the size is unchanged. */
void channel_refresh_mtu(struct meshlink_handle *mesh, struct node_t *n);
/* Refresh n, then every UDP-relay dest whose first hop is n. */
void channel_refresh_carrier(struct meshlink_handle *mesh, struct node_t *n);
/* Greater name yields keepalive so a same-tick pair collapses to one direction. */
static inline bool mesh_self_name_is_greater(const char *self_name, const char *peer_name) {
	return self_name && peer_name && strcmp(self_name, peer_name) > 0;
}
extern meshlink_log_level_t global_log_level;
extern meshlink_log_cb_t global_log_cb;
void handle_duplicate_node(meshlink_handle_t *mesh, struct node_t *n);
void handle_network_change(meshlink_handle_t *mesh, bool online);
/* socket(2) inside netns, or in the caller's namespace when netns is -1. */
int socket_in_netns(int domain, int type, int protocol, int netns);
void call_error_cb(meshlink_handle_t *mesh, meshlink_errno_t meshlink_errno);
void channel_receive(meshlink_handle_t *mesh, meshlink_node_t *node, const void *data, size_t len);

/* Internal: META admit+replace (protocol_auth). Not part of the public protocol.h surface. */
bool ack_replace_if_admitted(struct meshlink_handle *mesh, struct connection_t *c, int announced_devclass, bool drain_old);

/// Per-instance PRNG
static inline int prng(meshlink_handle_t *mesh, uint64_t max) {
	return xoshiro(mesh->prng_state) % max;
}

/// Fudge value of ~0.1 seconds, in microseconds.
static const unsigned int TIMER_FUDGE = 0x8000000;

#endif
