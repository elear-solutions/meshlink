/*
    devtools.c -- Debugging and quality control functions.
    Copyright (C) 2014, 2017 Guus Sliepen <guus@meshlink.io>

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

#include "system.h"
#include <assert.h>
#include <net/if.h>

#include "connection.h"
#include "list.h"
#include "logger.h"
#include "meshlink_internal.h"
#include "net.h"
#include "net_upgrade.h"
#include "node.h"
#include "node_storage.h"
#include "connection_policy.h"
#include "discovery.h"
#include "path_liveness.h"
#include "path_plpmtu.h"
#include "path_policy.h"
#include "path_policy_devtool.h"
#include "protocol.h"
#include "relay.h"
#include "relay_devtool.h"
#include "sptps.h"
#include "submesh.h"
#include "splay_tree.h"
#include "netutl.h"
#include "xalloc.h"

#include "devtools.h"

_Static_assert(DEVTOOL_MAX_RECENT == MAX_RECENT, "devtool_node_status_t.recent[] must mirror node_t.recent[]");
_Static_assert(DEVTOOL_MAX_CANONICAL == MAX_CANONICAL_SA, "devtool_node_status_t.canonical_resolved[] must mirror MAX_CANONICAL_SA");

static void nop_probe(void) {
	return;
}

static void keyrotate_nop_probe(int stage) {
	(void)stage;
	return;
}

static void inviter_commits_first_nop_probe(bool stage) {
	(void)stage;
	return;
}

static void sptps_renewal_nop_probe(meshlink_node_t *node) {
	(void)node;
	return;
}

static void upgrade_nop_probe(meshlink_handle_t *mesh, meshlink_node_t *node, devtool_upgrade_probe_stage_t stage) {
	(void)mesh;
	(void)node;
	(void)stage;
	return;
}

void (*devtool_trybind_probe)(void) = nop_probe;
void (*devtool_keyrotate_probe)(int stage) = keyrotate_nop_probe;
void (*devtool_set_inviter_commits_first)(bool inviter_commited_first) = inviter_commits_first_nop_probe;
void (*devtool_adns_resolve_probe)(void) = nop_probe;
void (*devtool_sptps_renewal_probe)(meshlink_node_t *node) = sptps_renewal_nop_probe;
void (*devtool_upgrade_probe)(meshlink_handle_t *mesh, meshlink_node_t *node, devtool_upgrade_probe_stage_t stage) = upgrade_nop_probe;
bool devtool_repeat_next_ack = false;
bool devtool_hold_cutover_ready = false;
volatile bool devtool_cutover_ready_held = false;

/* Return an array of edges in the current network graph.
 * Data captures the current state and will not be updated.
 * Caller must deallocate data when done.
 */
devtool_edge_t *devtool_get_all_edges(meshlink_handle_t *mesh, devtool_edge_t *edges, size_t *nmemb) {
	if(!mesh || !nmemb || (*nmemb && !edges)) {
		meshlink_errno = MESHLINK_EINVAL;
		return NULL;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	devtool_edge_t *result = NULL;
	unsigned int result_size = 0;

	result_size = mesh->edges->count / 2;

	// if result is smaller than edges, we have to dealloc all the excess devtool_edge_t
	if((size_t)result_size > *nmemb) {
		result = xrealloc(edges, result_size * sizeof(*result));
	} else {
		result = edges;
	}

	if(result) {
		devtool_edge_t *p = result;
		unsigned int n = 0;

		for splay_each(edge_t, e, mesh->edges) {
			// skip edges that do not represent a two-directional connection
			if(!e->reverse || e->reverse->to != e->from) {
				continue;
			}

			// don't count edges twice
			if(e->to < e->from) {
				continue;
			}

			assert(n < result_size);

			p->from = (meshlink_node_t *)e->from;
			p->to = (meshlink_node_t *)e->to;
			p->address = e->address.storage;
			p->weight = e->weight;

			n++;
			p++;
		}

		// shrink result to the actual amount of memory used
		result = xrealloc(result, n * sizeof(*result));
		*nmemb = n;
	} else {
		*nmemb = 0;
		meshlink_errno = MESHLINK_ENOMEM;
	}

	pthread_mutex_unlock(&mesh->mutex);

	return result;
}

static bool fstrwrite(const char *str, FILE *stream) {
	assert(stream);

	size_t len = strlen(str);

	if(fwrite((void *)str, 1, len, stream) != len) {
		return false;
	}

	return true;
}

bool devtool_export_json_all_edges_state(meshlink_handle_t *mesh, FILE *stream) {
	assert(stream);

	bool result = true;

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	// export edges and nodes
	size_t node_count = 0;
	size_t edge_count = 0;

	meshlink_node_t **nodes = meshlink_get_all_nodes(mesh, NULL, &node_count);
	devtool_edge_t *edges = devtool_get_all_edges(mesh, NULL, &edge_count);

	if((!nodes && node_count != 0) || (!edges && edge_count != 0)) {
		goto fail;
	}

	// export begin
	if(!fstrwrite("{\n", stream)) {
		goto fail;
	}

	if(!fstrwrite("\t\"backbone\": ", stream)) {
		goto fail;
	}

	if(mesh->backbone.name) {
		if(!fstrwrite("\"", stream) || !fstrwrite(mesh->backbone.name, stream) || !fstrwrite("\",\n", stream)) {
			goto fail;
		}
	} else if(!fstrwrite("null,\n", stream)) {
		goto fail;
	}

	// export nodes
	if(!fstrwrite("\t\"nodes\": {\n", stream)) {
		goto fail;
	}

	char buf[16];

	for(size_t i = 0; i < node_count; ++i) {
		if(!fstrwrite("\t\t\"", stream) || !fstrwrite(((node_t *)nodes[i])->name, stream) || !fstrwrite("\": {\n", stream)) {
			goto fail;
		}

		if(!fstrwrite("\t\t\t\"name\": \"", stream) || !fstrwrite(((node_t *)nodes[i])->name, stream) || !fstrwrite("\",\n", stream)) {
			goto fail;
		}

		snprintf(buf, sizeof(buf), "%d", ((node_t *)nodes[i])->devclass);

		if(!fstrwrite("\t\t\t\"devclass\": ", stream) || !fstrwrite(buf, stream) || !fstrwrite("\n", stream)) {
			goto fail;
		}

		if(!fstrwrite((i + 1) != node_count ? "\t\t},\n" : "\t\t}\n", stream)) {
			goto fail;
		}
	}

	if(!fstrwrite("\t},\n", stream)) {
		goto fail;
	}

	// export edges

	if(!fstrwrite("\t\"edges\": {\n", stream)) {
		goto fail;
	}

	for(size_t i = 0; i < edge_count; ++i) {
		if(!fstrwrite("\t\t\"", stream) || !fstrwrite(edges[i].from->name, stream) || !fstrwrite("_to_", stream) || !fstrwrite(edges[i].to->name, stream) || !fstrwrite("\": {\n", stream)) {
			goto fail;
		}

		if(!fstrwrite("\t\t\t\"from\": \"", stream) || !fstrwrite(edges[i].from->name, stream) || !fstrwrite("\",\n", stream)) {
			goto fail;
		}

		if(!fstrwrite("\t\t\t\"to\": \"", stream) || !fstrwrite(edges[i].to->name, stream) || !fstrwrite("\",\n", stream)) {
			goto fail;
		}

		char *host = NULL, *port = NULL, *address = NULL;
		sockaddr2str((const sockaddr_t *)&edges[i].address, &host, &port);

		if(host && port) {
			xasprintf(&address, "{ \"host\": \"%s\", \"port\": %s }", host, port);
		}

		free(host);
		free(port);

		if(!fstrwrite("\t\t\t\"address\": ", stream) || !fstrwrite(address ? address : "null", stream) || !fstrwrite(",\n", stream)) {
			free(address);
			goto fail;
		}

		free(address);

		snprintf(buf, sizeof(buf), "%d", edges[i].weight);

		if(!fstrwrite("\t\t\t\"weight\": ", stream) || !fstrwrite(buf, stream) || !fstrwrite("\n", stream)) {
			goto fail;
		}

		if(!fstrwrite((i + 1) != edge_count ? "\t\t},\n" : "\t\t}\n", stream)) {
			goto fail;
		}
	}

	if(!fstrwrite("\t}\n", stream)) {
		goto fail;
	}

	// DONE!

	if(!fstrwrite("}", stream)) {
		goto fail;
	}

	goto done;

fail:
	result = false;

done:
	free(nodes);
	free(edges);

	pthread_mutex_unlock(&mesh->mutex);

	return result;
}

static void devtool_get_reset_node_status(meshlink_handle_t *mesh, meshlink_node_t *node, devtool_node_status_t *status, bool reset) {
	node_t *internal = (node_t *)node;

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	if(status) {
		memcpy(&status->status, &internal->status, sizeof status->status);
		memcpy(&status->address, &internal->address, sizeof status->address);
		status->in_data = internal->in_data;
		status->out_data = internal->out_data;
		status->in_forward = internal->in_forward;
		status->out_forward = internal->out_forward;
		status->in_meta = internal->in_meta;
		status->out_meta = internal->out_meta;

		// External address information (from REQ_EXTERNAL messages)
		status->external_ip_address = internal->external_ip_address ? xstrdup(internal->external_ip_address) : NULL;
		status->canonical_address = internal->canonical_address ? xstrdup(internal->canonical_address) : NULL;

		// Meta connection information
		connection_t *c = internal->connection;
		memset(&status->meta_address, 0, sizeof status->meta_address);
		status->meta_connected = c && c->status.active;
		status->meta_via_canonical = c && c->status.via_canonical;
		status->meta_is_outgoing = c && c->outgoing;
		status->meta_activated_at = c ? c->activated_at : 0;
		status->meta_last_key_renewal = c ? c->last_key_renewal : 0;

		if(c) {
			memcpy(&status->meta_address, &c->address, sizeof status->meta_address);
		}

		status->upgrade_probe_active = internal->upgrade_probe != NULL;
		status->upgrade_backoff = internal->upgrade_backoff;

		// Recent direct addresses
		status->recent_count = 0;
		memset(status->recent, 0, sizeof status->recent);

		status->udp_tier = (int)internal->udp_tier;
		status->dest_path_tier = path_select_destination_tier(internal, false);
		status->meta_dial_tier = c ? (int)c->status.meta_dial_tier : (int)META_DIAL_DIRECT;
		status->would_probe_local_udp = path_udp_should_probe_local(mesh, internal, NULL);
		memset(status->recent_source, 0, sizeof status->recent_source);
		memset(status->recent_cap, 0, sizeof status->recent_cap);
		memset(status->canonical_resolved, 0, sizeof status->canonical_resolved);
		status->canonical_resolved_count = 0;
		memset(&status->upgrade_target, 0, sizeof status->upgrade_target);
		memset(&status->startup_skip, 0, sizeof status->startup_skip);

		status->active_route_kind = (int)internal->active_route.kind;
		status->active_route_carrier = (int)internal->active_route.relay_carrier;
		status->active_route_suspect = internal->active_route.suspect;
		status->active_route_local = internal->active_route.local;
		status->active_route_first_hop = internal->active_route.first_hop
		                                 ? internal->active_route.first_hop->name : NULL;
		status->candidate_active = internal->promotion_candidate.active;
		status->candidate_rounds = internal->promotion_candidate.successful_rounds;
		status->candidate_failures = internal->candidate_retry.failures;
		status->candidate_nonce = internal->promotion_candidate.active ? internal->promotion_candidate.nonce : 0;
		status->channel_mtu = internal->utcp ? utcp_get_mtu(internal->utcp) : 0;
		status->relay_budget = internal->relay_budget;
		memset(&status->candidate_endpoint, 0, sizeof status->candidate_endpoint);

		if(internal->promotion_candidate.active) {
			memcpy(&status->candidate_endpoint, &internal->promotion_candidate.endpoint, sizeof status->candidate_endpoint);
		}

		status->candidate_cooldown_remaining = 0;

		if(internal->candidate_retry.cooldown_until.tv_sec > mesh->loop.now.tv_sec) {
			status->candidate_cooldown_remaining = (int)(internal->candidate_retry.cooldown_until.tv_sec - mesh->loop.now.tv_sec);
		}

		if(internal->startup_skip_sa.sa.sa_family) {
			memcpy(&status->startup_skip, &internal->startup_skip_sa, sizeof status->startup_skip);
		}

		for(int i = 0; i < MAX_RECENT && internal->recent[i].sa.sa_family; i++) {
			memcpy(&status->recent[i], &internal->recent[i], sizeof status->recent[i]);
			status->recent_source[i] = (uint8_t)internal->recent_source[i];
			status->recent_cap[i] = internal->recent_cap[i];
			status->recent_count++;
		}

		if(internal->canonical_sa_count > 0 && internal->canonical_sa.sa.sa_family) {
			memcpy(&status->canonical_resolved[status->canonical_resolved_count++], &internal->canonical_sa, sizeof status->canonical_resolved[0]);
		}

		for(int i = 1; i < internal->canonical_sa_count && status->canonical_resolved_count < DEVTOOL_MAX_CANONICAL; i++) {
			memcpy(&status->canonical_resolved[status->canonical_resolved_count++], &internal->canonical_extra[i - 1], sizeof status->canonical_resolved[0]);
		}

		path_tier_t hop_tier = path_select_hop_tier(internal, true);
		status->active_meta_tier = (int)hop_tier;
		status->upgrade_ineligible_reason = path_upgrade_ineligible_reason(mesh, internal);
		status->validkey = internal->status.validkey;
		status->waitingforkey = internal->status.waitingforkey;
		status->sptps_state = internal->sptps.state;
		status->sptps_outseqno = internal->sptps.outseqno;
		status->sptps_restart_count = internal->sptps_restart_count;
		status->punch_requests_sent = internal->peer_udp.requests_sent;
		status->punch_hints_sent = internal->punch_hints_sent;
		status->punch_request_step = internal->peer_udp.request_step;
		memset(&status->udp_observation, 0, sizeof status->udp_observation);
		{
			sockaddr_t observed;

			status->udp_observation_fresh = path_get_fresh_udp_observation(mesh, internal, &observed);

			if(status->udp_observation_fresh) {
				memcpy(&status->udp_observation, &observed, sizeof observed > sizeof status->udp_observation ? sizeof status->udp_observation : sizeof observed);
			}
		}
		status->connection_generation = c && c->outgoing ? c->outgoing->generation : 0;
		status->meta_drain_active = false;
		{
			upgrade_cutover_snapshot_t cut;

			upgrade_cutover_snapshot(internal, &cut);
			status->cutover_state = cut.state;
			status->cutover_id = cut.id;
			status->cutover_timer_armed = cut.timer_armed;
			status->cutover_pending_records = cut.pending_records;
			status->cutover_pending_bytes = cut.pending_bytes;
			status->cutover_has_standby = cut.has_standby;
		}
		status->key_retry_step = internal->key_retry_step;
		status->key_retry_epoch = internal->key_retry_epoch;
		status->key_retry_armed = internal->key_retry_at.tv_sec || internal->key_retry_at.tv_nsec;
		status->key_delivery_uncertain = internal->key_delivery_uncertain;
		status->pending_punch_hint = internal->peer_udp.pending_hint.sa.sa_family != AF_UNSPEC;
		status->punch_challenge_provenance = (uint8_t)internal->peer_udp.challenge.provenance;
		status->punch_challenge_attempts = internal->peer_udp.challenge.attempts;
		status->punch_challenge_active = internal->peer_udp.challenge.active;
		memset(&status->punch_challenge_endpoint, 0, sizeof status->punch_challenge_endpoint);

		if(internal->peer_udp.challenge.active) {
			memcpy(&status->punch_challenge_endpoint, &internal->peer_udp.challenge.endpoint,
			       sizeof internal->peer_udp.challenge.endpoint > sizeof status->punch_challenge_endpoint
			       ? sizeof status->punch_challenge_endpoint : sizeof internal->peer_udp.challenge.endpoint);
		}

		status->rebind_challenge_active = internal->udp_rebind.challenge_active;
		status->rebind_seen = internal->udp_rebind.seen;
		status->rebind_migrated = internal->udp_rebind.migrated;
		status->rebind_failed = internal->udp_rebind.failed;
		status->fallback_oversize_redirects = internal->fallback_oversize_redirects;
		status->relay_oversize_drops = internal->relay_oversize_drops;
		status->plpmtu_state = (devtool_plpmtu_state_t)internal->plpmtu.state;
		status->plpmtu_size = internal->plpmtu.size;
		status->plpmtu_largest_failed = internal->plpmtu.largest_failed;
		status->plpmtu_probe_size = internal->plpmtu.probe_size;
		status->plpmtu_hostile = internal->plpmtu.hostile;
		status->plpmtu_raise_in_sec = internal->plpmtu.raise_at.tv_sec > mesh->loop.now.tv_sec
		                              ? (int)(internal->plpmtu.raise_at.tv_sec - mesh->loop.now.tv_sec) : 0;
		status->plpmtu_probes_sent = internal->plpmtu.probes_sent;
		status->plpmtu_probes_lost = internal->plpmtu.probes_lost;
		status->plpmtu_probes_oversize = internal->plpmtu.probes_oversize;
		status->plpmtu_black_holes = internal->plpmtu.black_holes;
		status->plpmtu_emsgsize = internal->plpmtu.emsgsize;
		status->plpmtu_cache_hits = internal->plpmtu.cache_hits;
		status->relay_output_confirmed = internal->relay_hop.confirmed && relay_hop_udp_ready(internal);
		status->relay_output_demanded = relay_hop_demanded(mesh, internal);
		status->peer_udp_channel_count = internal->peer_udp.channel_count;
		status->relay_verifications = internal->plpmtu.relay_verifications;
		status->relay_verify_failures = internal->plpmtu.relay_verify_failures;
		status->relay_verify_admission_delays = internal->plpmtu.relay_verify_admission_delays;
		status->relay_verified_age_sec = internal->plpmtu.relay_verified_at.tv_sec
		                                 ? mesh->loop.now.tv_sec - internal->plpmtu.relay_verified_at.tv_sec : -1;
		status->relay_verification_overdue_ms = internal->plpmtu.relay_verify_at.tv_sec
		                                      ? (int64_t)(mesh->loop.now.tv_sec - internal->plpmtu.relay_verify_at.tv_sec) * 1000 + (mesh->loop.now.tv_nsec - internal->plpmtu.relay_verify_at.tv_nsec) / 1000000 : 0;
		if(status->relay_verification_overdue_ms < 0) { status->relay_verification_overdue_ms = 0; }
		status->relay_challenges_sent = internal->relay_hop.challenges_sent;
		status->relay_confirmations = internal->relay_hop.confirmations;
		status->relay_challenge_failures = internal->relay_hop.failures;
		status->relay_admission_delays = internal->relay_hop.admission_delays;
		status->relay_udp_sent = internal->relay_hop.udp_sent;
		status->relay_meta_fallbacks = internal->relay_hop.meta_fallbacks;
		status->relay_fallback_unready = internal->relay_hop.fallback_reason[RELAY_UDP_UNREADY];
		status->relay_fallback_oversize = internal->relay_hop.fallback_reason[RELAY_UDP_OVERSIZE];
		status->relay_fallback_no_socket = internal->relay_hop.fallback_reason[RELAY_UDP_NO_SOCKET];
		status->relay_fallback_would_block = internal->relay_hop.fallback_reason[RELAY_UDP_WOULD_BLOCK];
		status->relay_fallback_emsgsize = internal->relay_hop.fallback_reason[RELAY_UDP_EMSGSIZE];
		status->relay_fallback_hard_error = internal->relay_hop.fallback_reason[RELAY_UDP_HARD_ERROR];
		status->liveness_state = (devtool_liveness_state_t)internal->liveness.state;
		status->liveness_probes_sent = internal->liveness.probes_sent;
		status->liveness_retries = internal->liveness.retries;
		status->liveness_giveups = internal->liveness.giveups;
		status->keepalive_interval_ms = internal->keepalive.interval_ms;
		status->keepalives_sent = internal->keepalive.sent;
		status->keepalive_expiries = internal->keepalive.expiries;
		memset(&status->rebind_candidate_endpoint, 0, sizeof status->rebind_candidate_endpoint);

		if(internal->udp_rebind.candidate.sa.sa_family) {
			memcpy(&status->rebind_candidate_endpoint, &internal->udp_rebind.candidate,
			       sizeof internal->udp_rebind.candidate > sizeof status->rebind_candidate_endpoint
			       ? sizeof status->rebind_candidate_endpoint : sizeof internal->udp_rebind.candidate);
		}

		status->devtool_status_version = DEVTOOL_NODE_STATUS_VERSION;

		/* Query and proven/unavailable state is the mesh's backbone exchange.
		   Only the backbone node reports it. private_carrier is per connection. */
		if((connection_policy_is_backbone(mesh, internal)
		                && mesh->backbone_udp.confirmed
		                && mesh->backbone_udp.source == ADDR_SRC_BACKBONE_PRIVATE)
		                || (internal->connection && internal->connection->status.private_carrier)) {
			status->private_path_state = DEVTOOL_PRIVATE_PATH_PROVEN;
		} else if(connection_policy_is_backbone(mesh, internal)
		                && mesh->bb_private.ever_proven
		                && !path_backbone_private_public_data_allowed(mesh, internal)) {
			status->private_path_state = DEVTOOL_PRIVATE_PATH_UNAVAILABLE;
		} else if(connection_policy_is_backbone(mesh, internal)
		                && (mesh->bb_private.query_id || mesh->bb_private.count)) {
			status->private_path_state = DEVTOOL_PRIVATE_PATH_QUERYING;
		} else {
			status->private_path_state = DEVTOOL_PRIVATE_PATH_NONE;
		}

		status->local_discovery_active = internal->local_discovery.active;
		status->local_discovery_exhausted = internal->local_discovery.exhausted;
		status->local_discovery_tries = internal->local_discovery.tries;
		status->local_discovery_broadcasts = internal->local_discovery.broadcasts;
		status->local_discovery_unicasts = internal->local_discovery.unicasts;
		status->local_discovery_skips = internal->local_discovery.skips;
		status->local_discovery_carrier_failures = internal->local_discovery.carrier_failures;
		status->local_discovery_skip_reason = internal->local_discovery.skip_reason;
		status->local_discovery_runs = internal->local_discovery.runs;
		status->local_discovery_confirms = internal->local_discovery.confirms;

		for list_each(connection_t, other, mesh->connections) {
			if(other->status.drain_only && other->name && !strcmp(other->name, internal->name)) {
				status->meta_drain_active = true;
				break;
			}
		}

		sockaddr_t target;
		memset(&target, 0, sizeof target);

		if(path_best_direct_meta(internal, c ? &c->address : NULL, &target, NULL)) {
			memcpy(&status->upgrade_target, &target, sizeof status->upgrade_target);
		}

		// Derive UDP connection status
		if(internal == mesh->self) {
			status->udp_status = DEVTOOL_UDP_WORKING;
		} else if(!internal->status.reachable) {
			status->udp_status = DEVTOOL_UDP_IMPOSSIBLE;
		} else if(!internal->status.validkey) {
			status->udp_status = DEVTOOL_UDP_UNKNOWN;
		} else if(internal->status.udp_confirmed) {
			status->udp_status = DEVTOOL_UDP_WORKING;
		} else if(internal->local_discovery.exhausted || internal->liveness.gave_up) {
			status->udp_status = DEVTOOL_UDP_FAILED;
		} else if(internal->local_discovery.active || internal->peer_udp.challenge.active) {
			status->udp_status = DEVTOOL_UDP_TRYING;
		} else {
			status->udp_status = DEVTOOL_UDP_UNKNOWN;
		}
	}

	if(reset) {
		internal->in_data = 0;
		internal->out_data = 0;
		internal->in_forward = 0;
		internal->out_forward = 0;
		internal->in_meta = 0;
		internal->out_meta = 0;
		internal->local_discovery.broadcasts = 0;
		internal->local_discovery.unicasts = 0;
		internal->local_discovery.skips = 0;
		internal->local_discovery.carrier_failures = 0;
		internal->local_discovery.runs = 0;
		internal->local_discovery.confirms = 0;
	}

	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_get_node_status(meshlink_handle_t *mesh, meshlink_node_t *node, devtool_node_status_t *status) {
	if(!mesh || !node || !status) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	devtool_get_reset_node_status(mesh, node, status, false);
}

void devtool_reset_node_counters(meshlink_handle_t *mesh, meshlink_node_t *node, devtool_node_status_t *status) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	devtool_get_reset_node_status(mesh, node, status, true);
}

meshlink_submesh_t **devtool_get_all_submeshes(meshlink_handle_t *mesh, meshlink_submesh_t **submeshes, size_t *nmemb) {
	if(!mesh || !nmemb || (*nmemb && !submeshes)) {
		meshlink_errno = MESHLINK_EINVAL;
		return NULL;
	}

	meshlink_submesh_t **result;

	//lock mesh->nodes
	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	*nmemb = mesh->submeshes->count;
	result = realloc(submeshes, *nmemb * sizeof(*submeshes));

	if(result) {
		meshlink_submesh_t **p = result;

		for list_each(submesh_t, s, mesh->submeshes) {
			*p++ = (meshlink_submesh_t *)s;
		}
	} else {
		*nmemb = 0;
		free(submeshes);
		meshlink_errno = MESHLINK_ENOMEM;
	}

	pthread_mutex_unlock(&mesh->mutex);

	return result;
}

meshlink_handle_t *devtool_open_in_netns(const char *confbase, const char *name, const char *appname, dev_class_t devclass, int netns) {
	meshlink_open_params_t *params = meshlink_open_params_init(confbase, name, appname, devclass);
	params->netns = dup(netns);
	meshlink_handle_t *handle;

	if(params->netns == -1) {
		handle = NULL;
		meshlink_errno = MESHLINK_EINVAL;
	} else {
		handle = meshlink_open_ex(params);
	}

	meshlink_open_params_free(params);

	return handle;
}

void devtool_force_sptps_renewal(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	connection_t *c = n->connection;

	n->last_req_key = -3600;

	if(c) {
		c->last_key_renewal = -3600;
	}

	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_release_cutover_ready(meshlink_handle_t *mesh, meshlink_node_t *node) {
	bool ok = false;

	if(!mesh || !node) {
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	devtool_hold_cutover_ready = false;
	ok = upgrade_cutover_release_ready(mesh, (node_t *)node);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_shutdown_meta_primary(meshlink_handle_t *mesh, meshlink_node_t *node) {
	connection_t *c;
	bool ok = false;

	if(!mesh || !node) {
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	c = ((node_t *)node)->connection;

	if(c && c->socket >= 0) {
		shutdown(c->socket, SHUT_RDWR);
		ok = true;
	}

	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_queue_req_key(meshlink_handle_t *mesh, meshlink_node_t *node) {
	bool ok = false;

	if(!mesh || !node) {
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	ok = send_req_key(mesh, (node_t *)node);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_inject_meta_request(meshlink_handle_t *mesh, meshlink_node_t *node, const char *request) {
	node_t *n;
	connection_t *target = NULL;
	bool ok = false;

	if(!mesh || !node || !request) {
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	n = (node_t *)node;

	if(mesh->connections) {
		for list_each(connection_t, c, mesh->connections) {
			if(c->status.spare && c->node == n) {
				target = c;
				break;
			}
		}
	}

	if(!target) {
		target = n->connection;
	}

	if(target) {
		ok = receive_request(mesh, target, request);
	}

	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

void devtool_abort_meta_cutover(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	upgrade_cutover_test_abort(mesh, (node_t *)node);
	pthread_mutex_unlock(&mesh->mutex);
}

const char *devtool_get_backbone_name(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return NULL;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	const char *name = connection_policy_backbone_name(mesh);
	pthread_mutex_unlock(&mesh->mutex);
	return name;
}

meshlink_node_t *devtool_get_backbone(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return NULL;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	meshlink_node_t *node = (meshlink_node_t *)connection_policy_backbone(mesh);
	pthread_mutex_unlock(&mesh->mutex);
	return node;
}

void devtool_set_allow_peer_bootstrap(meshlink_handle_t *mesh, bool allow) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	mesh->allow_peer_bootstrap = allow;
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_node_has_conflict_backbone(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool conflict = ((node_t *)node)->status.conflict_backbone;
	pthread_mutex_unlock(&mesh->mutex);
	return conflict;
}

unsigned devtool_outgoing_count(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	unsigned count = mesh->outgoings ? mesh->outgoings->count : 0;
	pthread_mutex_unlock(&mesh->mutex);
	return count;
}

int devtool_backbone_intent_purpose(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return -1;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	int purpose = -1;

	if(mesh->outgoings) {
		for list_each(outgoing_t, outgoing, mesh->outgoings) {
			if(outgoing->purpose == META_PURPOSE_BACKBONE_REQUIRED) {
				purpose = (int)outgoing->purpose;
				break;
			}
		}
	}

	pthread_mutex_unlock(&mesh->mutex);
	return purpose;
}

const char *devtool_backbone_intent_name(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return NULL;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	const char *name = NULL;

	if(mesh->outgoings) {
		for list_each(outgoing_t, outgoing, mesh->outgoings) {
			if(outgoing->purpose == META_PURPOSE_BACKBONE_REQUIRED && outgoing->node) {
				name = outgoing->node->name;
				break;
			}
		}
	}

	pthread_mutex_unlock(&mesh->mutex);
	return name;
}

int devtool_backbone_intent_retry_step(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return -1;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	int step = -1;

	if(mesh->outgoings) {
		for list_each(outgoing_t, outgoing, mesh->outgoings) {
			if(outgoing->purpose == META_PURPOSE_BACKBONE_REQUIRED) {
				step = (int)outgoing->retry_step;
				break;
			}
		}
	}

	pthread_mutex_unlock(&mesh->mutex);
	return step;
}

bool devtool_backbone_intent_retry_deadline(meshlink_handle_t *mesh, struct timespec *deadline) {
	if(!mesh || !deadline) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool armed = false;

	if(mesh->outgoings) {
		for list_each(outgoing_t, outgoing, mesh->outgoings) {
			if(outgoing->purpose == META_PURPOSE_BACKBONE_REQUIRED && outgoing->ev.cb) {
				*deadline = outgoing->ev.tv;
				armed = true;
				break;
			}
		}
	}

	pthread_mutex_unlock(&mesh->mutex);
	return armed;
}

bool devtool_self_initiates_meta(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool initiates = mesh->self && mesh->self->devclass != DEV_CLASS_BACKBONE
	                 && !connection_policy_is_backbone(mesh, mesh->self);
	pthread_mutex_unlock(&mesh->mutex);
	return initiates;
}

bool devtool_discovery_baseline_ready(meshlink_handle_t *mesh) {
	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ready = discovery_baseline_ready(mesh);
	pthread_mutex_unlock(&mesh->mutex);
	return ready;
}

void devtool_discovery_change_iface(meshlink_handle_t *mesh, int index, bool up) {
	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	discovery_change_iface(mesh, index, up);
	pthread_mutex_unlock(&mesh->mutex);
}

unsigned devtool_network_change_redials(meshlink_handle_t *mesh) {
	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	unsigned redials = mesh->network_change_redials;
	pthread_mutex_unlock(&mesh->mutex);
	return redials;
}

bool devtool_discovery_response(meshlink_handle_t *mesh, const char *name, const char *fingerprint,
                                const struct sockaddr *addr, uint16_t port) {
	sockaddr_t sa;

	if(!mesh || !name || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_copy_sockaddr(&sa, (const sockaddr_t *)addr);
	bool learned = discovery_handle_response(mesh, name, fingerprint, &sa, port);
	pthread_mutex_unlock(&mesh->mutex);
	return learned;
}

bool devtool_learn_discovery_address(meshlink_handle_t *mesh, meshlink_node_t *node,
                                     const struct sockaddr *addr) {
	sockaddr_t sa;

	if(!mesh || !node || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_copy_sockaddr(&sa, (const sockaddr_t *)addr);

	if(sa.sa.sa_family == AF_UNSPEC) {
		pthread_mutex_unlock(&mesh->mutex);
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	bool material = false;

	path_learn_address_cap_ex(mesh, (node_t *)node, &sa, ADDR_SRC_DISCOVERY, PATH_CAP_BOTH, &material);
	connection_policy_on_discovery(mesh, (node_t *)node, &sa, ADDR_SRC_DISCOVERY, material);
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

void devtool_clear_lan_discovery_presence(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	n->lan_presence.last_discovered_at = 0;
	n->lan_presence.network_epoch = 0;
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_lan_discovery_query_pending(meshlink_handle_t *mesh) {
	bool pending;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	pending = mesh->discovery.lan_query_timeout.node.data != NULL;
	pthread_mutex_unlock(&mesh->mutex);
	return pending;
}

unsigned devtool_lan_discovery_query_fires(meshlink_handle_t *mesh) {
	unsigned fires;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	fires = mesh->discovery.lan_query_fires;
	pthread_mutex_unlock(&mesh->mutex);
	return fires;
}

int devtool_lan_discovery_query_delay_ms(meshlink_handle_t *mesh) {
	struct timespec due;
	struct timespec now;
	int64_t ms;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return -1;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	if(!mesh->discovery.lan_query_timeout.node.data) {
		pthread_mutex_unlock(&mesh->mutex);
		return -1;
	}

	due = mesh->discovery.lan_query_timeout.tv;
	now = mesh->loop.now;
	pthread_mutex_unlock(&mesh->mutex);

	ms = (int64_t)(due.tv_sec - now.tv_sec) * 1000 + (due.tv_nsec - now.tv_nsec) / 1000000;
	return (int)ms;
}

bool devtool_fire_lan_discovery_query(meshlink_handle_t *mesh) {
	timeout_t *timeout;
	timeout_cb_t cb;
	void *data;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	timeout = &mesh->discovery.lan_query_timeout;

	if(!timeout->cb || !timeout->node.data) {
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	cb = timeout->cb;
	data = timeout->data;
	timeout_del(&mesh->loop, timeout);
	cb(&mesh->loop, data);
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

void devtool_note_inbound_mdns_query(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	discovery_consider_lan_query(mesh);
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_inject_add_edge(meshlink_handle_t *mesh, const char *from_name, int from_devclass, const char *to_name, int to_devclass) {
	static unsigned seq;
	unsigned id;
	char request[1024];
	char cname[] = "devtool";
	connection_t c;
	bool ok;

	if(!mesh || !from_name || !to_name) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	id = ++seq;
	memset(&c, 0, sizeof c);
	c.socket = -1;
	c.mesh = mesh;
	c.name = cname;
	snprintf(request, sizeof request, "%d %x %s %d %s %s %s %s %d %s %x %d %d %x",
	         ADD_EDGE, id, from_name, from_devclass, CORE_MESH,
	         to_name, "192.168.1.50", "655", to_devclass, CORE_MESH,
	         0, 1, 0, id);
	ok = add_edge_h(mesh, &c, request);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

void devtool_discovery_stop(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	discovery_stop(mesh);
}

unsigned devtool_lan_intent_count(meshlink_handle_t *mesh) {
	unsigned count = 0;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	if(mesh->outgoings) {
		for list_each(outgoing_t, outgoing, mesh->outgoings) {
			if(outgoing->purpose == META_PURPOSE_LAN_RESILIENCE) {
				count++;
			}
		}
	}

	pthread_mutex_unlock(&mesh->mutex);
	return count;
}

unsigned devtool_local_adjacency_count(meshlink_handle_t *mesh) {
	unsigned count = 0;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	if(mesh->nodes) {
		for splay_each(node_t, n, mesh->nodes) {
			if(n != mesh->self && connection_policy_is_local_adjacency(mesh, n)) {
				count++;
			}
		}
	}

	pthread_mutex_unlock(&mesh->mutex);
	return count;
}

bool devtool_try_ack_replace(meshlink_handle_t *mesh, meshlink_node_t *node,
                             const struct sockaddr *from, int announced_devclass) {
	connection_t fake;
	node_t *n;
	bool ok;

	if(!mesh || !node || !from || announced_devclass < 0 || announced_devclass >= DEV_CLASS_COUNT) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	n = (node_t *)node;
	memset(&fake, 0, sizeof fake);
	fake.name = n->name;
	fake.mesh = mesh;
	path_copy_sockaddr(&fake.address, (const sockaddr_t *)from);

	ok = ack_replace_if_admitted(mesh, &fake, announced_devclass, false);

	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

void devtool_set_node_devclass(meshlink_handle_t *mesh, meshlink_node_t *node, int devclass) {
	if(!mesh || !node || devclass < 0 || devclass >= DEV_CLASS_COUNT) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	if(n->devclass != (dev_class_t)devclass) {
		n->devclass = (dev_class_t)devclass;
		node_storage_mark(n, NODE_STORAGE_CONFIG);
		if(n == mesh->self) {
			node_storage_profile_changed(mesh);
		}
	}
	connection_policy_on_devclass(mesh, n);
	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_free_node_status(devtool_node_status_t *status) {
	if(!status) {
		return;
	}

	// Free the dynamically allocated strings
	free(status->external_ip_address);
	free(status->canonical_address);
	
	// Clear the pointers to prevent double-free
	status->external_ip_address = NULL;
	status->canonical_address = NULL;
}

void devtool_set_meta_status_cb(meshlink_handle_t *mesh, meshlink_node_status_cb_t cb) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	mesh->meta_status_cb = cb;
	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_set_external_ip_address(meshlink_handle_t *mesh, meshlink_node_t *node, const char *external_ip_address) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	free(n->external_ip_address);
	n->external_ip_address = external_ip_address ? xstrdup(external_ip_address) : NULL;
	pthread_mutex_unlock(&mesh->mutex);
}

/* RFC1918/ULA/loopback prefixes so a devtool-pinned speculative address stays
   on-link. Refresh does not replace an override. */
void devtool_set_broad_local_network(meshlink_handle_t *mesh) {
	local_iface_addr_t addrs[6];

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	memset(addrs, 0, sizeof addrs);
	addrs[0].ifindex = 1;
	addrs[0].flags = IFF_UP | IFF_LOOPBACK;
	addrs[0].prefix_len = 8;
	addrs[0].address.sa.sa_family = AF_INET;
	inet_pton(AF_INET, "127.0.0.1", &addrs[0].address.in.sin_addr);

	addrs[1].ifindex = 2;
	addrs[1].flags = IFF_UP;
	addrs[1].prefix_len = 8;
	addrs[1].address.sa.sa_family = AF_INET;
	inet_pton(AF_INET, "10.0.0.1", &addrs[1].address.in.sin_addr);

	addrs[2].ifindex = 3;
	addrs[2].flags = IFF_UP;
	addrs[2].prefix_len = 16;
	addrs[2].address.sa.sa_family = AF_INET;
	inet_pton(AF_INET, "192.168.0.1", &addrs[2].address.in.sin_addr);

	addrs[3].ifindex = 4;
	addrs[3].flags = IFF_UP;
	addrs[3].prefix_len = 12;
	addrs[3].address.sa.sa_family = AF_INET;
	inet_pton(AF_INET, "172.16.0.1", &addrs[3].address.in.sin_addr);

	addrs[4].ifindex = 5;
	addrs[4].flags = IFF_UP;
	addrs[4].prefix_len = 7;
	addrs[4].address.sa.sa_family = AF_INET6;
	inet_pton(AF_INET6, "fd00::1", &addrs[4].address.in6.sin6_addr);

	addrs[5].ifindex = 6;
	addrs[5].flags = IFF_UP;
	addrs[5].prefix_len = 10;
	addrs[5].address.sa.sa_family = AF_INET6;
	inet_pton(AF_INET6, "fe80::1", &addrs[5].address.in6.sin6_addr);
	addrs[5].address.in6.sin6_scope_id = 6;

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	local_network_set_snapshot(mesh, addrs, 6);
	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_update_node_udp(meshlink_handle_t *mesh, meshlink_node_t *node, const struct sockaddr *addr) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	const sockaddr_t *sa = (const sockaddr_t *)addr;

	if(n != mesh->self && sa && sa->sa.sa_family == AF_UNSPEC) {
		/* Forget every learned dest: cache entry, n->address and recent[].
		   update_node_udp() must not take the address itself: it would install
		   AF_UNSPEC as a real dest and log it as an unknown address.
		   n->address may own AF_UNKNOWN strings; recent[] only holds shallow
		   copies of them, so free once and zero both. recent[] is persisted,
		   so mark the node dirty like node_add_recent_address() does. Self is
		   left to update_node_udp(), which refuses it with a warning. */
		update_node_udp(mesh, n, NULL);
		sockaddrfree(&n->address);
		memset(&n->address, 0, sizeof n->address);
		path_clear_recent(n);
		n->udp_tier = PATH_TIER_NONE;
		n->last_path_tier = PATH_TIER_NONE;
	} else {
		update_node_udp(mesh, n, sa);
	}

	pthread_mutex_unlock(&mesh->mutex);
}

static bool devtool_pick_udp_address(meshlink_handle_t *mesh, meshlink_node_t *node, struct sockaddr_storage *addr, int *sock, bool advance) {
	if(!mesh || !node || !addr || !sock) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	int saved_choice = n->udp_choice;
	uint64_t saved_prng[4];
	memcpy(saved_prng, mesh->prng_state, sizeof saved_prng);

	sockaddr_t sa_buf;
	const sockaddr_t *sa = NULL;
	choose_udp_address(mesh, n, &sa, sock, &sa_buf);

	if(!advance) {
		n->udp_choice = saved_choice;
		memcpy(mesh->prng_state, saved_prng, sizeof saved_prng);
	}

	if(!sa || sa->sa.sa_family == AF_UNSPEC || sa->sa.sa_family == AF_UNKNOWN) {
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	memset(addr, 0, sizeof(*addr));
	memcpy(addr, &sa->storage, sizeof(*addr));
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_choose_udp_address(meshlink_handle_t *mesh, meshlink_node_t *node, struct sockaddr_storage *addr, int *sock) {
	return devtool_pick_udp_address(mesh, node, addr, sock, false);
}

bool devtool_choose_udp_address_advance(meshlink_handle_t *mesh, meshlink_node_t *node, struct sockaddr_storage *addr, int *sock) {
	return devtool_pick_udp_address(mesh, node, addr, sock, true);
}

bool devtool_graph_may_seed_udp(meshlink_handle_t *mesh, meshlink_node_t *node, const struct sockaddr *addr) {
	if(!mesh || !node || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ok = graph_may_seed_udp((node_t *)node, (const sockaddr_t *)addr);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

/* Test pins and planted UDP proofs are commit points: rank once and record. */
static void commit_ranked_route(meshlink_handle_t *mesh, node_t *n) {
	path_target_t target;

	if(path_select_fallback(mesh, n, &target)) {
		path_record_active_route(mesh, n, &target);
	}
}

bool devtool_force_relay_path(meshlink_handle_t *mesh, meshlink_node_t *dest, meshlink_node_t *nexthop) {
	if(!mesh || !dest || !nexthop) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *d = (node_t *)dest;
	node_t *h = (node_t *)nexthop;

	if(d == h || !h->status.validkey) {
		pthread_mutex_unlock(&mesh->mutex);
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	d->nexthop = h;
	d->prev_nexthop = h;
	d->status.forced_relay = true;
	d->status.udp_confirmed = false;
	h->status.udp_confirmed = true;
	path_plpmtu_pause(mesh, d);
	path_liveness_stop(mesh, d);
	d->relay_budget = 0;
	channel_refresh_mtu(mesh, d);
	commit_ranked_route(mesh, d);
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

void devtool_set_udp_confirmed(meshlink_handle_t *mesh, meshlink_node_t *node, bool confirmed) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;

	if(n == mesh->backbone_udp.node) {
		if(confirmed) {
			n->status.udp_confirmed = true;
			n->status.forced_relay = false;
			mesh->backbone_udp.confirmed = true;

			if(n->address.sa.sa_family) {
				path_copy_sockaddr(&mesh->backbone_udp.endpoint, &n->address);
				mesh->backbone_udp.source = n->address_source;
			}

			commit_ranked_route(mesh, n);
		} else {
			path_note_udp_demoted_reason(mesh, n, "devtool");
		}

		pthread_mutex_unlock(&mesh->mutex);
		return;
	}

	n->status.udp_confirmed = confirmed;
	if(mesh->self->devclass == DEV_CLASS_BACKBONE) {
		/* Explicit readiness seeding for isolated relay cases. Natural proof
		   tests never call this setter on the NMN output. */
		n->relay_hop.confirmed = confirmed;
		if(confirmed) { path_copy_sockaddr(&n->relay_hop.confirmed_endpoint, &n->address); }
	}

	if(confirmed) {
		n->status.forced_relay = false;
		commit_ranked_route(mesh, n);
	} else if(n->active_route.kind == DATA_ROUTE_DIRECT_UDP) {
		commit_ranked_route(mesh, n);
	} else if(!n->devtool_force_meta && n->status.validkey && n->status.reachable
	                && path_peer_udp_punching_allowed(mesh, n)) {
		path_local_discovery_start(mesh, n);
	}

	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_restart_local_discovery(meshlink_handle_t *mesh, meshlink_node_t *node) {
	node_t *n;
	bool active;

	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	n = (node_t *)node;
	path_note_udp_demoted_reason(mesh, n, "devtool local discovery");
	path_local_discovery_start(mesh, n);
	active = n->local_discovery.active;

	if(active) {
		path_local_discovery_tick(mesh, n);
	}

	pthread_mutex_unlock(&mesh->mutex);
	return active;
}

void devtool_rebind_age_current_rx(meshlink_handle_t *mesh, meshlink_node_t *node, int age_ms) {
	node_t *n;
	int64_t sec;
	int64_t ms;

	if(!mesh || !node || age_ms < 0) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	n = (node_t *)node;
	n->udp_rebind.current_rx_at = mesh->loop.now;
	sec = age_ms / 1000;
	ms = age_ms % 1000;
	n->udp_rebind.current_rx_at.tv_sec -= sec;

	if(n->udp_rebind.current_rx_at.tv_nsec < ms * 1000000L) {
		n->udp_rebind.current_rx_at.tv_sec--;
		n->udp_rebind.current_rx_at.tv_nsec += 1000000000L - ms * 1000000L;
	} else {
		n->udp_rebind.current_rx_at.tv_nsec -= ms * 1000000L;
	}

	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_rebind_observe(meshlink_handle_t *mesh, meshlink_node_t *node, const struct sockaddr *sa) {
	node_t *n;
	sockaddr_t from;

	if(!mesh || !node || !sa) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	n = (node_t *)node;
	path_copy_sockaddr(&from, (const sockaddr_t *)sa);
	path_rebind_observe_rx(mesh, n, &from);
	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_force_meta(meshlink_handle_t *mesh, meshlink_node_t *node, bool enabled) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;

	n->devtool_force_meta = enabled;

	if(enabled) {
		path_plpmtu_pause(mesh, n);
		path_liveness_stop(mesh, n);
		path_keepalive_stop(mesh, n);
		timeout_del(&mesh->loop, &n->promotion_timer);
		path_punch_cancel(mesh, n);
		path_rebind_cancel(mesh, n);
		path_suspect_stop(mesh, n);
		n->status.udp_confirmed = false;
		n->status.want_udp = false;
		n->udp_tier = PATH_TIER_NONE;
		n->probe_dest_override_active = false;
		memset(&n->promotion_candidate, 0, sizeof n->promotion_candidate);

		if(n == mesh->backbone_udp.node) {
			mesh->backbone_udp.confirmed = false;
			memset(&mesh->backbone_udp.confirmed_at, 0, sizeof mesh->backbone_udp.confirmed_at);
			mesh->backbone_udp.liveness_nonce = 0;
		}
	} else if(n->status.validkey && n->status.reachable) {
		if(n == mesh->backbone_udp.node || connection_policy_backbone_udp_required(mesh, n)) {
			path_backbone_udp_start(mesh, n);
		} else if(path_peer_udp_punching_allowed(mesh, n)) {
			/* Ordinary-peer PMTU starts in path_punch_accept_reply(), after
			   the nonce and source match. Releasing the hold only emits the
			   challenge. */
			path_punch_release(mesh, n);
		}
	}

	commit_ranked_route(mesh, n);
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_plant_recent_address(meshlink_handle_t *mesh, meshlink_node_t *node, const struct sockaddr *addr) {
	if(!mesh || !node || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	sockaddr_t sa;

	path_copy_sockaddr(&sa, (const sockaddr_t *)addr);

	if(sa.sa.sa_family == AF_UNSPEC) {
		meshlink_errno = MESHLINK_EINVAL;
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	path_plant_recent(n, &sa);

	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_plant_meta_hybrid_address(meshlink_handle_t *mesh, meshlink_node_t *node, const struct sockaddr *addr) {
	if(!mesh || !node || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	sockaddr_t sa;

	path_copy_sockaddr(&sa, (const sockaddr_t *)addr);

	if(sa.sa.sa_family == AF_UNSPEC) {
		meshlink_errno = MESHLINK_EINVAL;
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	path_plant_recent(n, &sa);
	n->recent_cap[0] = PATH_CAP_BOTH;

	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_confirm_udp_from(meshlink_handle_t *mesh, meshlink_node_t *node, const struct sockaddr *addr, int tier) {
	if(!mesh || !node || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	sockaddr_t sa;

	if(tier < PATH_TIER_DIRECT_LOCAL_UDP || tier > PATH_TIER_NONE) {
		meshlink_errno = MESHLINK_EINVAL;
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	path_copy_sockaddr(&sa, (const sockaddr_t *)addr);

	if(sa.sa.sa_family == AF_UNSPEC) {
		meshlink_errno = MESHLINK_EINVAL;
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	update_node_udp(mesh, n, &sa);
	n->status.udp_confirmed = true;
	n->status.forced_relay = false;
	n->udp_tier = (path_tier_t)tier;
	n->udp_local_probe_next = 0;

	if(n == mesh->backbone_udp.node) {
		mesh->backbone_udp.confirmed = true;
		path_copy_sockaddr(&mesh->backbone_udp.endpoint, &sa);
		mesh->backbone_udp.source = n->address_source;
	}

	commit_ranked_route(mesh, n);
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_promote_udp_if_better(meshlink_handle_t *mesh, meshlink_node_t *node, const struct sockaddr *addr) {
	sockaddr_t sa;
	node_t *n;
	bool ok;

	if(!mesh || !node || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	n = (node_t *)node;
	path_copy_sockaddr(&sa, (const sockaddr_t *)addr);

	if(sa.sa.sa_family == AF_UNSPEC) {
		meshlink_errno = MESHLINK_EINVAL;
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	ok = path_promote_udp_if_better(mesh, n, &sa);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_send_raw_record(meshlink_handle_t *mesh, meshlink_node_t *to, uint8_t type, const void *data, size_t len) {
	if(!mesh || !to) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)to;
	bool ok = false;

	if(data && len) {
		ok = sptps_send_record(&n->sptps, type, data, (uint16_t)len);
	} else {
		ok = relay_inject_inner(mesh, n, type);
	}

	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_set_plpmtu(meshlink_handle_t *mesh, meshlink_node_t *node, uint16_t size) {
	if(!mesh || !node || (size && (size < MINMTU || size > MTU))) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	path_plpmtu_pause(mesh, n);
	n->plpmtu.state = size ? PLPMTU_COMPLETE : PLPMTU_DISABLED;
	n->plpmtu.size = size;
	update_node_pmtu(mesh, n);
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

void devtool_clear_relay_reports(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	relay_devtool_clear_reports(mesh);
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_seed_relay_report(meshlink_handle_t *mesh, const char *origin, const char *destination, unsigned age_sec, bool have_reported) {
	if(!mesh || !origin || !destination) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ok = relay_devtool_seed_report(mesh, origin, destination, age_sec, have_reported);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_has_relay_report(meshlink_handle_t *mesh, const char *origin, const char *destination) {
	if(!mesh || !origin || !destination) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool found = relay_devtool_has_report(mesh, origin, destination);
	pthread_mutex_unlock(&mesh->mutex);
	return found;
}

bool devtool_relay_report_have_reported(meshlink_handle_t *mesh, const char *origin, const char *destination) {
	if(!mesh || !origin || !destination) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool stamped = relay_devtool_have_reported(mesh, origin, destination);
	pthread_mutex_unlock(&mesh->mutex);
	return stamped;
}

size_t devtool_relay_report_count(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	size_t n = relay_devtool_report_count(mesh);
	pthread_mutex_unlock(&mesh->mutex);
	return n;
}

bool devtool_fill_relay_reports(meshlink_handle_t *mesh, size_t count, unsigned age_sec, bool have_reported) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ok = relay_devtool_fill_reports(mesh, count, age_sec, have_reported);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

void devtool_fail_relay_reports(meshlink_handle_t *mesh, bool fail) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	relay_devtool_force_report_null_connection(mesh, fail);
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_handle_relay_aliased(meshlink_handle_t *mesh, meshlink_node_t *from, const void *data, size_t len) {
	if(!mesh || !from || !data || !len || len > UINT16_MAX) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ok = relay_devtool_handle_aliased(mesh, (node_t *)from, data, (uint16_t)len);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_send_meta_sptps(meshlink_handle_t *mesh, meshlink_node_t *dest, uint8_t type, const void *data, size_t len) {
	if(!mesh || !dest) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ok = relay_devtool_send_meta_sptps(mesh, (node_t *)dest, type, data, len);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

void devtool_fail_relay_realloc(meshlink_handle_t *mesh, bool fail) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	relay_devtool_fail_realloc(mesh, fail);
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_handle_req_relay_mtu(meshlink_handle_t *mesh, meshlink_node_t *from, const char *request) {
	if(!mesh || !from || !request) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ok = relay_devtool_handle_req_relay_mtu(mesh, (node_t *)from, request);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_path_policy_cover_unit(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ok = path_policy_cover_unit(mesh, (node_t *)node);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

int devtool_select_destination_tier(meshlink_handle_t *mesh, meshlink_node_t *node, bool meta_in) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return (int)PATH_TIER_NONE;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_tier_t selected = path_select_destination_tier((node_t *)node, meta_in);
	pthread_mutex_unlock(&mesh->mutex);
	return (int)selected;
}

int devtool_select_hop_tier(meshlink_handle_t *mesh, meshlink_node_t *node, bool meta_in) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return (int)PATH_TIER_NONE;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_tier_t selected = path_select_hop_tier((node_t *)node, meta_in);
	pthread_mutex_unlock(&mesh->mutex);
	return (int)selected;
}

int devtool_select_dest_with_udp(meshlink_handle_t *mesh, meshlink_node_t *dest, bool dest_udp, meshlink_node_t *hop, bool hop_udp, bool meta_in) {
	if(!mesh || !dest) {
		meshlink_errno = MESHLINK_EINVAL;
		return (int)PATH_TIER_NONE;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *d = (node_t *)dest;
	node_t *h = (node_t *)hop;

	d->status.udp_confirmed = dest_udp;

	if(!dest_udp) {
		path_plpmtu_pause(mesh, d);
	}

	if(h && h != d) {
		d->nexthop = h;
		d->status.forced_relay = true;
		h->status.udp_confirmed = hop_udp;

		if(!hop_udp) {
			path_plpmtu_pause(mesh, h);
		}

		if(hop_udp && h->status.validkey) {
			h->status.temp_udp_confirmed = false;
		}
	}

	path_tier_t selected = path_select_destination_tier(d, meta_in);
	pthread_mutex_unlock(&mesh->mutex);
	return (int)selected;
}

void devtool_path_route_tick(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_route_tick(mesh, (node_t *)node);
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_apply_send_target(meshlink_handle_t *mesh, meshlink_node_t *node, int *chosen_kind) {
	if(!mesh || !node || !chosen_kind) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_target_t target;
	bool ok = path_active_send_target(mesh, (node_t *)node, &target);

	if(ok) {
		*chosen_kind = (int)target.kind;
		path_record_active_route(mesh, (node_t *)node, &target);
	}

	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

bool devtool_candidate_probe_target(meshlink_handle_t *mesh, meshlink_node_t *node, struct sockaddr_storage *addr, uint64_t *nonce) {
	if(!mesh || !node || !addr || !nonce) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	sockaddr_t sa;
	memset(&sa, 0, sizeof sa);
	bool ok = path_candidate_probe_target(mesh, (node_t *)node, &sa, nonce);

	memset(addr, 0, sizeof *addr);

	if(ok) {
		memcpy(addr, &sa, sizeof sa < sizeof *addr ? sizeof sa : sizeof *addr);
	}

	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

void devtool_observe_probe_reply(meshlink_handle_t *mesh, meshlink_node_t *node, const struct sockaddr *addr, uint64_t nonce) {
	if(!mesh || !node || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_observe_probe_reply(mesh, (node_t *)node, (const sockaddr_t *)addr, nonce);
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_suspect_probe_target(meshlink_handle_t *mesh, meshlink_node_t *node, struct sockaddr_storage *addr, uint64_t *nonce) {
	if(!mesh || !node || !addr || !nonce) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	sockaddr_t sa;
	memset(&sa, 0, sizeof sa);
	bool ok = path_suspect_probe_target(mesh, (node_t *)node, &sa, nonce);

	memset(addr, 0, sizeof *addr);

	if(ok) {
		memcpy(addr, &sa, sizeof sa < sizeof *addr ? sizeof sa : sizeof *addr);
	}

	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

void devtool_note_route_suspect(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_note_route_suspect(mesh, (node_t *)node, "reliable retransmit");
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_has_live_fallback(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool live = path_has_live_fallback(mesh, (node_t *)node);
	pthread_mutex_unlock(&mesh->mutex);
	return live;
}

void devtool_age_route(meshlink_handle_t *mesh, meshlink_node_t *node, int seconds) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;

	if(n->active_route.selected_at.tv_sec) {
		n->active_route.selected_at.tv_sec -= seconds;
	}

	if(n->active_route.suspect_at.tv_sec) {
		n->active_route.suspect_at.tv_sec -= seconds;
	}

	if(n->suspect_validation.deadline.tv_sec || n->suspect_validation.deadline.tv_nsec) {
		n->suspect_validation.deadline.tv_sec -= seconds;
	}

	if(n->active_route.kind == DATA_ROUTE_RELAY
	                && n->active_route.relay_carrier == RELAY_CARRIER_UDP
	                && n->active_route.first_hop) {
		suspect_validation_t *hs = &n->active_route.first_hop->suspect_validation;

		if(hs->deadline.tv_sec || hs->deadline.tv_nsec) {
			hs->deadline.tv_sec -= seconds;
		}
	}

	if(n->active_route.healthy_since.tv_sec) {
		n->active_route.healthy_since.tv_sec -= seconds;
	}

	/* Time travel must not race the wall-clock suspect timer: tick owns the
	   expire after age_route, matching the tests that then observe/tick. */
	timeout_del(&mesh->loop, &n->suspect_validation.timer);

	if(n->active_route.kind == DATA_ROUTE_RELAY
	                && n->active_route.relay_carrier == RELAY_CARRIER_UDP
	                && n->active_route.first_hop) {
		timeout_del(&mesh->loop, &n->active_route.first_hop->suspect_validation.timer);
	}

	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_disarm_suspect_timer(meshlink_handle_t *mesh, meshlink_node_t *node) {
	node_t *n;

	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	n = (node_t *)node;
	timeout_del(&mesh->loop, &n->suspect_validation.timer);

	if(n->active_route.kind == DATA_ROUTE_RELAY
	                && n->active_route.relay_carrier == RELAY_CARRIER_UDP
	                && n->active_route.first_hop) {
		timeout_del(&mesh->loop, &n->active_route.first_hop->suspect_validation.timer);
	}

	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_age_candidate(meshlink_handle_t *mesh, meshlink_node_t *node, int seconds) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;

	if(n->promotion_candidate.first_success.tv_sec) {
		n->promotion_candidate.first_success.tv_sec -= seconds;
	}

	if(n->promotion_candidate.deadline.tv_sec) {
		n->promotion_candidate.deadline.tv_sec -= seconds;
	}

	if(n->candidate_retry.cooldown_until.tv_sec) {
		n->candidate_retry.cooldown_until.tv_sec -= seconds;
	}

	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_candidate_clear_cooldown(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_candidate_clear_cooldown(mesh, (node_t *)node);
	pthread_mutex_unlock(&mesh->mutex);
}

unsigned devtool_meta_pings_sent(meshlink_handle_t *mesh, meshlink_node_t *node) {
	unsigned count;

	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;
	count = n->connection ? n->connection->pings_sent : 0;
	pthread_mutex_unlock(&mesh->mutex);
	return count;
}

unsigned devtool_liveness_probes_sent(meshlink_handle_t *mesh, meshlink_node_t *node) {
	unsigned count;

	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	count = ((node_t *)node)->liveness.probes_sent;
	pthread_mutex_unlock(&mesh->mutex);
	return count;
}

bool devtool_drop_next_direct_udp_records(meshlink_handle_t *mesh, meshlink_node_t *node, unsigned count) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	((node_t *)node)->devtool_drop_direct_udp_records = count;
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_drop_size_probes_above(meshlink_handle_t *mesh, meshlink_node_t *node, uint16_t limit) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	((node_t *)node)->devtool_drop_size_probes_above = limit;
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_drop_liveness_replies(meshlink_handle_t *mesh, meshlink_node_t *node, uint8_t count) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	((node_t *)node)->devtool_drop_liveness_replies = count;
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_plpmtu_raise_due(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)node;

	n->plpmtu.raise_at.tv_sec = 0;
	n->plpmtu.raise_at.tv_nsec = 0;
	path_plpmtu_tick(mesh, n);
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_set_keepalive_interval(meshlink_handle_t *mesh, meshlink_node_t *node, uint32_t ms) {
	if(!mesh || !node || ms < PATH_KEEPALIVE_FLOOR_MS) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	((node_t *)node)->keepalive.interval_ms = ms;
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_plpmtu_cache_entry(meshlink_handle_t *mesh, meshlink_node_t *node, int index, devtool_plpmtu_cache_entry_t *out) {
	const path_mtu_cache_entry_t *e;

	if(!mesh || !node || !out || index < 0 || index >= PATH_MTU_CACHE_ENTRIES) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	e = &((node_t *)node)->mtu_cache[index];
	memset(out, 0, sizeof *out);
	out->family = e->family;
	memcpy(out->addr, e->addr, sizeof out->addr);
	out->size = e->size;
	out->largest_failed = e->largest_failed;
	out->flags = e->flags;
	out->raise_backoff = e->raise_backoff;
	out->keepalive_ms = e->keepalive_ms;
	out->updated_at = e->updated_at;
	out->net_fp = e->net_fp;
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_liveness_probe_warranted(meshlink_handle_t *mesh, meshlink_node_t *node) {
	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool warranted = path_liveness_probe_warranted(mesh, (node_t *)node);
	pthread_mutex_unlock(&mesh->mutex);
	return warranted;
}

unsigned devtool_probe_second_tokens(meshlink_handle_t *mesh) {
	unsigned tokens;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_scheduler_init(mesh);
	tokens = mesh->probe_budget.second_tokens;
	pthread_mutex_unlock(&mesh->mutex);
	return tokens;
}

unsigned devtool_probe_minute_tokens(meshlink_handle_t *mesh) {
	unsigned tokens;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_scheduler_init(mesh);
	tokens = mesh->probe_budget.minute_tokens;
	pthread_mutex_unlock(&mesh->mutex);
	return tokens;
}

uint64_t devtool_probe_optional_packets_sent(meshlink_handle_t *mesh) {
	uint64_t n;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_scheduler_init(mesh);
	n = mesh->probe_budget.optional_packets_sent;
	pthread_mutex_unlock(&mesh->mutex);
	return n;
}

unsigned devtool_probe_active_transactions(meshlink_handle_t *mesh) {
	unsigned n;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_scheduler_init(mesh);
	n = mesh->probe_budget.active_transactions;
	pthread_mutex_unlock(&mesh->mutex);
	return n;
}

void devtool_set_probe_budget(meshlink_handle_t *mesh, unsigned second, unsigned minute, unsigned txns) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_scheduler_set_budget(mesh, second, minute, txns);
	pthread_mutex_unlock(&mesh->mutex);
}

unsigned devtool_candidate_requests_sent(meshlink_handle_t *mesh, meshlink_node_t *node) {
	unsigned n;

	if(!mesh || !node) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	n = ((node_t *)node)->promotion_candidate.requests_sent;
	pthread_mutex_unlock(&mesh->mutex);
	return n;
}

void devtool_scheduler_drain(meshlink_handle_t *mesh) {
	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	path_scheduler_drain(mesh);
	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_set_backbone_udp_keepalive(meshlink_handle_t *mesh, int seconds) {
	if(!mesh || seconds < 1) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	mesh->backbone_udp_keepalive_sec = seconds;
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_backbone_udp_confirmed(meshlink_handle_t *mesh) {
	bool confirmed;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	confirmed = mesh->backbone_udp.confirmed && mesh->backbone_udp.node
	            && mesh->backbone_udp.node->status.udp_confirmed;
	pthread_mutex_unlock(&mesh->mutex);
	return confirmed;
}

bool devtool_backbone_udp_timer_armed(meshlink_handle_t *mesh) {
	bool armed;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	armed = mesh->backbone_udp.timer.cb != NULL;
	pthread_mutex_unlock(&mesh->mutex);
	return armed;
}

bool devtool_backbone_udp_endpoint(meshlink_handle_t *mesh, struct sockaddr_storage *addr) {
	if(!mesh || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	if(mesh->backbone_udp.endpoint.sa.sa_family == AF_UNSPEC
	                || mesh->backbone_udp.endpoint.sa.sa_family == AF_UNKNOWN) {
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	path_copy_sockaddr((sockaddr_t *)addr, &mesh->backbone_udp.endpoint);
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

bool devtool_backbone_udp_failed_endpoint(meshlink_handle_t *mesh, struct sockaddr_storage *addr) {
	if(!mesh || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	if(mesh->backbone_udp.failed_endpoint.sa.sa_family == AF_UNSPEC
	                || mesh->backbone_udp.failed_endpoint.sa.sa_family == AF_UNKNOWN) {
		pthread_mutex_unlock(&mesh->mutex);
		return false;
	}

	path_copy_sockaddr((sockaddr_t *)addr, &mesh->backbone_udp.failed_endpoint);
	pthread_mutex_unlock(&mesh->mutex);
	return true;
}

unsigned devtool_backbone_udp_establish_step(meshlink_handle_t *mesh) {
	unsigned step;

	if(!mesh) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	step = mesh->backbone_udp.establish_step;
	pthread_mutex_unlock(&mesh->mutex);
	return step;
}

size_t devtool_backbone_private_set(meshlink_handle_t *mesh, struct sockaddr_storage *addrs, size_t max, uint32_t *revision) {
	size_t count;

	if(!mesh || (max && !addrs)) {
		meshlink_errno = MESHLINK_EINVAL;
		return 0;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	count = mesh->bb_private.count;

	for(size_t i = 0; i < count && i < max; i++) {
		memset(&addrs[i], 0, sizeof addrs[i]);
		path_copy_sockaddr((sockaddr_t *)&addrs[i], &mesh->bb_private.endpoints[i].sa);
	}

	if(revision) {
		*revision = mesh->bb_private.revision;
	}

	pthread_mutex_unlock(&mesh->mutex);
	return count;
}

bool devtool_relay_cover_unit(meshlink_handle_t *mesh, meshlink_node_t *from, meshlink_node_t *dest, meshlink_node_t *hop) {
	if(!mesh || !from || !dest || !hop) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	bool ok = relay_devtool_cover_unit(mesh, (node_t *)from, (node_t *)dest, (node_t *)hop);
	pthread_mutex_unlock(&mesh->mutex);
	return ok;
}

void devtool_relay_hard_send_error(meshlink_handle_t *mesh, meshlink_node_t *hop) {
	if(!mesh || !hop) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)hop;
	relay_on_hard_send_error(mesh, n, &n->address, n->sock);
	pthread_mutex_unlock(&mesh->mutex);
}

void devtool_relay_hard_send_error_at(meshlink_handle_t *mesh, meshlink_node_t *hop, const struct sockaddr *addr, int sock) {
	if(!mesh || !hop || !addr) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	relay_on_hard_send_error(mesh, (node_t *)hop, (const sockaddr_t *)addr, sock);
	pthread_mutex_unlock(&mesh->mutex);
}

bool devtool_inject_broadcast_hard_send(meshlink_handle_t *mesh, meshlink_node_t *hop) {
	if(!mesh || !hop) {
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	if(pthread_mutex_lock(&mesh->mutex) != 0) {
		abort();
	}

	node_t *n = (node_t *)hop;

	if(!n->prevedge || !n->status.validkey) {
		pthread_mutex_unlock(&mesh->mutex);
		meshlink_errno = MESHLINK_EINVAL;
		return false;
	}

	bool saved = n->status.broadcast;
	uint8_t probe[64];
	memset(probe, 0, sizeof probe);
	memset(&n->broadcast_dest, 0, sizeof n->broadcast_dest);
	n->broadcast_dest.in.sin_family = AF_INET;
	n->broadcast_dest.in.sin_addr.s_addr = htonl(0xffffffffu);
	n->broadcast_dest.in.sin_port = n->prevedge->address.in.sin_port;
	n->status.broadcast = true;
	relay_devtool_get(mesh)->inject_hard_send_error = true;
	(void)sptps_send_record(&n->sptps, PKT_PROBE, probe, sizeof probe);
	n->status.broadcast = saved;
	memset(&n->broadcast_dest, 0, sizeof n->broadcast_dest);

	bool injected = !relay_devtool_get(mesh)->inject_hard_send_error;
	relay_devtool_get(mesh)->inject_hard_send_error = false;
	pthread_mutex_unlock(&mesh->mutex);
	return injected;
}

void devtool_fill_port_mismatch(const struct sockaddr_storage *src, struct sockaddr_storage *dst) {
	sockaddr_t in = {0};
	sockaddr_t out = {0};

	if(!src || !dst) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	in.storage = *src;
	relay_fill_port_mismatch(&in, &out);
	*dst = out.storage;
}

void devtool_fill_host_mismatch(const struct sockaddr_storage *src, struct sockaddr_storage *dst) {
	sockaddr_t in = {0};
	sockaddr_t out = {0};

	if(!src || !dst) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	in.storage = *src;
	relay_fill_host_mismatch(&in, &out);
	*dst = out.storage;
}

void devtool_fill_mcast_ff02_1(struct sockaddr_storage *dst) {
	sockaddr_t out = {0};

	if(!dst) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	relay_fill_mcast_ff02_1(&out);
	*dst = out.storage;
}

void devtool_fill_bcast_ipv4(struct sockaddr_storage *dst) {
	sockaddr_t out = {0};

	if(!dst) {
		meshlink_errno = MESHLINK_EINVAL;
		return;
	}

	relay_fill_bcast_ipv4(&out);
	*dst = out.storage;
}

void devtool_set_outgoing_startup_ms(int ms) {
	outgoing_set_startup_ms(ms);
}
