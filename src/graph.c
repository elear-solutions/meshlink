/*
    graph.c -- graph algorithms
    Copyright (C) 2014 Guus Sliepen <guus@meshlink.io>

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

/* We need to generate two trees from the graph:

   1. A minimum spanning tree for broadcasts,
   2. A single-source shortest path tree for unicasts.

   Actually, the first one alone would suffice but would make unicast packets
   take longer routes than necessary.

   For the MST algorithm we can choose from Prim's or Kruskal's. I personally
   favour Kruskal's, because we make an extra AVL tree of edges sorted on
   weights (metric). That tree only has to be updated when an edge is added or
   removed, and during the MST algorithm we just have go linearly through that
   tree, adding safe edges until #edges = #nodes - 1. The implementation here
   however is not so fast, because I tried to avoid having to make a forest and
   merge trees.

   For the SSSP algorithm Dijkstra's seems to be a nice choice. Currently a
   simple breadth-first search is presented here.

   The SSSP algorithm will also be used to determine whether nodes are
   reachable from the source. It will also set the correct destination address
   and port of a node if possible.
*/

#include "system.h"

#include "connection.h"
#include "edge.h"
#include "graph.h"
#include "list.h"
#include "logger.h"
#include "meshlink_internal.h"
#include "netutl.h"
#include "node.h"
#include "node_storage.h"
#include "path_liveness.h"
#include "path_plpmtu.h"
#include "path_policy.h"
#include "protocol.h"
#include "relay.h"
#include "utils.h"
#include "xalloc.h"
#include "graph.h"

/* Implementation of a simple breadth-first search algorithm.
   Running time: O(E)
*/

static void sssp_bfs(meshlink_handle_t *mesh) {
	list_t *todo_list = list_alloc(NULL);

	/* Clear visited status on nodes */

	for splay_each(node_t, n, mesh->nodes) {
		n->status.visited = false;
		n->distance = -1;
	}

	/* Begin with mesh->self */

	mesh->self->status.visited = mesh->threadstarted;
	mesh->self->nexthop = mesh->self;
	mesh->self->prevedge = NULL;
	mesh->self->distance = 0;
	list_insert_head(todo_list, mesh->self);

	/* Loop while todo_list is filled */

	for list_each(node_t, n, todo_list) {                   /* "n" is the node from which we start */
		logger(mesh, MESHLINK_DEBUG, " Examining edges from %s", n->name);

		if(n->distance < 0) {
			abort();
		}

		for splay_each(edge_t, e, n->edge_tree) {       /* "e" is the edge connected to "from" */
			if(!e->reverse) {
				continue;
			}

			/* Situation:

			           /
			          /
			   ----->(n)---e-->(e->to)
			          \
			           \

			   Where e is an edge, (n) and (e->to) are nodes.
			   n->address is set to the e->address of the edge left of n to n.
			   We are currently examining the edge e right of n from n:

			   - If edge e provides for better reachability of e->to, update
			     e->to and (re)add it to the todo_list to (re)examine the reachability
			     of nodes behind it.
			 */

			if(e->to->status.visited
			                && (e->to->distance != n->distance + 1 || e->weight >= e->to->prevedge->weight)) {
				continue;
			}

			e->to->status.visited = true;

			if(!e->to->status.forced_relay) {
				e->to->nexthop = (n->nexthop == mesh->self) ? e->to : n->nexthop;
			}

			e->to->prevedge = e;
			e->to->distance = n->distance + 1;

			/* Skip NLB-equivalent edge destinations. Parent n's META being
			   canonical does not mean e->address is the relay. */

			if(!(e->options & OPTION_INDIRECT)
			                && !path_address_matches_canonical(e->to, &e->address)
			                && !path_address_shares_canonical_ip(e->to, &e->address)) {
				/* META may use a private edge address; UDP still refuses RFC1918/ULA. */
				node_add_recent_address_cap(mesh, e->to, &e->address, ADDR_SRC_EDGE_DIRECT, PATH_CAP_BOTH);

				if(graph_may_seed_udp(e->to, &e->address)) {
					update_node_udp_from(mesh, e->to, &e->address, ADDR_SRC_EDGE_DIRECT);
				}
			}

			list_insert_tail(todo_list, e->to);
		}

		list_next = list_node->next; /* Because the list_insert_tail() above could have added something extra for us! */
		list_delete_node(todo_list, list_node);
	}

	list_free(todo_list);
}

static void check_reachability(meshlink_handle_t *mesh) {
	/* Check reachability status. */

	int reachable = -1; /* Don't count ourself */

	for splay_each(node_t, n, mesh->nodes) {
		if(n->status.visited) {
			reachable++;
		}

		/* Check for nodes that have changed session_id */
		if(n->status.visited && n->prevedge && n->prevedge->reverse->session_id != n->session_id) {
			logger(mesh, MESHLINK_DEBUG, "Node %s has a new session ID", n->name);

			/* A session_id of 0 means we have not seen this node before; that is not a replaced session. */
			bool session_replaced = n->session_id != 0;

			n->session_id = n->prevedge->reverse->session_id;

			if(session_replaced && mesh->node_session_cb) {
				mesh->node_session_cb(mesh, (meshlink_node_t *)n);
			}

			path_backbone_private_on_session_change(mesh, n);
			n->last_path_tier = PATH_TIER_NONE;
			path_clear_udp_observation(n);

			if(n->utcp) {
				utcp_reset_all_connections(n->utcp);
			}

			node_set_validkey(mesh, n, false);
			sptps_stop(&n->sptps);
			node_kex_on_session_change(mesh, n);
			n->last_req_key = -3600;

			n->status.udp_confirmed = false;
			n->relay_budget = 0;

			relay_hop_stop(mesh, n);
			path_plpmtu_stop(mesh, n);
			path_liveness_stop(mesh, n);
			path_keepalive_stop(mesh, n);
			path_local_discovery_stop(mesh, n);
			path_rebind_cancel(mesh, n);
			path_punch_cancel(mesh, n);
			timeout_del(&mesh->loop, &n->promotion_timer);
			timeout_del(&mesh->loop, &n->punch_timer);
			timeout_del(&mesh->loop, &n->rebind_timer);
			memset(&n->promotion_candidate, 0, sizeof n->promotion_candidate);
			path_suspect_stop(mesh, n);
			path_scheduler_cancel_node(mesh, n);
			n->probe_dest_override_active = false;
			path_backbone_udp_reset(mesh, n);
			path_peer_ensure_udp_key(mesh, n);
			channel_refresh_carrier(mesh, n);
		}

		if(n->status.visited != n->status.reachable) {
			n->status.reachable = !n->status.reachable;
			if(n->status.blacklisted) {
				node_storage_mark(n, NODE_STORAGE_EDGE);
			}

			if(!n->status.blacklisted) {
				if(n->status.reachable) {
					logger(mesh, MESHLINK_DEBUG, "Node %s became reachable", n->name);
					if(!node_storage_note_edge(mesh, n, true, time(NULL))) {
						logger(mesh, MESHLINK_WARNING, "Could not write host config file for node %s!\n", n->name);
					}
				} else {
					logger(mesh, MESHLINK_DEBUG, "Node %s became unreachable", n->name);
					(void)node_storage_note_edge(mesh, n, false, time(NULL));
					n->relay_budget = 0;
					n->status.forced_relay = false;
				}
			}

			n->status.udp_confirmed = false;
			n->relay_budget = 0;

			relay_hop_stop(mesh, n);
			path_plpmtu_stop(mesh, n);
			path_liveness_stop(mesh, n);
			path_keepalive_stop(mesh, n);
			path_local_discovery_stop(mesh, n);
			path_rebind_cancel(mesh, n);
			path_punch_cancel(mesh, n);
			timeout_del(&mesh->loop, &n->promotion_timer);
			timeout_del(&mesh->loop, &n->punch_timer);
			timeout_del(&mesh->loop, &n->rebind_timer);
			memset(&n->promotion_candidate, 0, sizeof n->promotion_candidate);
			path_suspect_stop(mesh, n);
			path_scheduler_cancel_node(mesh, n);
			n->probe_dest_override_active = false;
			path_backbone_udp_reset(mesh, n);

			if(!n->status.blacklisted) {
				update_node_status(mesh, n);
			}

			if(!n->status.reachable) {
				update_node_udp(mesh, n, NULL);
				n->status.broadcast = false;
				n->last_path_tier = PATH_TIER_NONE;
			}

			channel_refresh_carrier(mesh, n);

			/* After the carrier refresh, so a node that is back retransmits at the
			   MTU of the path it is reachable on now. */
			if(n->utcp) {
				utcp_offline(n->utcp, !n->status.reachable);
			}

			if(n->status.reachable) {
				path_peer_ensure_udp_key(mesh, n);
			}
		}
	}

	if(mesh->reachable != reachable) {
		if(!reachable) {
			mesh->last_unreachable = mesh->loop.now.tv_sec;

			if(mesh->threadstarted && mesh->periodictimer.cb) {
				timeout_set(&mesh->loop, &mesh->periodictimer, &(struct timespec) {
					0, prng(mesh, TIMER_FUDGE)
				});
			}
		}

		mesh->reachable = reachable;
	}
}

void graph(meshlink_handle_t *mesh) {
	sssp_bfs(mesh);

	for splay_each(node_t, n, mesh->nodes) {
		relay_clear_budget_if_nexthop_changed(mesh, n);
	}

	check_reachability(mesh);
}
