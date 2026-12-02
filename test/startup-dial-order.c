/* Startup dialing after meshlink_start.
   - Discovery's first interface scan after a start only records a baseline:
     it is not a network change and does not redial. A later change to an
     interface does.
   - A node dials the address its last direct dial got through first, LAN
     addresses next and public addresses last, so a public address that does
     not answer from inside the LAN does not hold up one that does.
   - A redial for a network change does not mark the address the dial was
     trying as failed: the restarted dial uses it again at once. */
#ifdef NDEBUG
#undef NDEBUG
#endif

#include "system.h"
#include <assert.h>
#include <string.h>
#include <time.h>

#include "meshlink.h"
#include "devtools.h"
#include "utils.h"

#define PREFIX "startup_dial_order"
/* TEST-NET-3: routed nowhere, so a dial to it waits out the startup timeout. */
#define PUBLIC_IP "203.0.113.7"
#define ROUNDS 3
/* The waits the bugs fell back to are 1 s and more. */
#define RETURN_LIMIT_MS 700
#define FAKE_IFINDEX 4099

static struct sync_flag up_flag;

static void status_cb(meshlink_handle_t *mesh, meshlink_node_t *node, bool reachable) {
	(void)mesh;

	if(!strcmp(node->name, "a") && reachable) {
		set_sync_flag(&up_flag, true);
	}
}

static long now_ms(void) {
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static meshlink_handle_t *open_mesh(const char *suffix, const char *name, dev_class_t devclass, bool discovery) {
	char *dir;

	assert(asprintf(&dir, "%s_conf.%s", PREFIX, suffix) > 0);
	assert(meshlink_destroy(dir));
	meshlink_handle_t *mesh = meshlink_open(dir, name, PREFIX, devclass);
	assert(mesh);
	free(dir);
	meshlink_enable_discovery(mesh, discovery);
	return mesh;
}

/* Stops b, starts it again, optionally signals a network change while the
   first dial is in flight, and returns how long a took to become reachable. */
static long restart_ms(meshlink_handle_t *b, bool network_change) {
	meshlink_stop(b);
	reset_sync_flag(&up_flag);
	long started = now_ms();
	assert(meshlink_start(b));

	if(network_change) {
		meshlink_hint_network_change(b);
	}

	assert(wait_sync_flag(&up_flag, 15));
	return now_ms() - started;
}

static void test_first_scan_is_a_baseline(void) {
	meshlink_handle_t *mesh = open_mesh("scan", "s", DEV_CLASS_STATIONARY, true);

	assert(meshlink_start(mesh));

	for(int i = 0; i < 500 && !devtool_discovery_baseline_ready(mesh); i++) {
		usleep(10000);
	}

	assert(devtool_discovery_baseline_ready(mesh));
	assert(devtool_network_change_redials(mesh) == 0);

	devtool_discovery_change_iface(mesh, FAKE_IFINDEX, true);
	assert(devtool_network_change_redials(mesh) == 1);
	devtool_discovery_change_iface(mesh, FAKE_IFINDEX, false);
	assert(devtool_network_change_redials(mesh) == 2);

	meshlink_close(mesh);
}

static void test_dial_order_and_restart(void) {
	meshlink_handle_t *a = open_mesh("a", "a", DEV_CLASS_BACKBONE, false);
	meshlink_handle_t *b = open_mesh("b", "b", DEV_CLASS_STATIONARY, false);

	join_meshlink_peer(a, b);
	meshlink_set_node_status_cb(b, status_cb);
	assert(meshlink_start(b));
	assert(wait_sync_flag(&up_flag, 15));

	/* a's public address, as a REQ_EXTERNAL report or an invitation would
	   give it, learned after the LAN address that works. */
	meshlink_node_t *a_at_b = meshlink_get_node(b, "a");
	assert(a_at_b);
	hint_address(b, a_at_b, PUBLIC_IP, meshlink_get_port(a));

	for(int round = 0; round < ROUNDS; round++) {
		long plain = restart_ms(b, false);
		fprintf(stderr, "round %d: a reachable %ld ms after the start\n", round, plain);
		assert(plain < RETURN_LIMIT_MS);

		long changed = restart_ms(b, true);
		fprintf(stderr, "round %d: a reachable %ld ms after the start and a network change\n", round, changed);
		assert(changed < RETURN_LIMIT_MS);
	}

	meshlink_close(b);
	meshlink_close(a);
}

int main(void) {
	init_sync_flag(&up_flag);
	meshlink_set_log_cb(NULL, MESHLINK_DEBUG, log_cb);

	test_first_scan_is_a_baseline();
	test_dial_order_and_restart();
	return 0;
}
