/* A discovery response names a node and announces its key. Names are unique
   only within a mesh, so a node of another mesh on the same LAN can carry the
   name of one of ours. Its address must not be learned for our node. */
#ifdef NDEBUG
#undef NDEBUG
#endif

#include "system.h"
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "meshlink.h"
#include "devtools.h"
#include "utils.h"

#define PREFIX "discovery_identity"
#define FOREIGN_IP "192.168.1.60"
#define OURS_IP "192.168.1.61"
#define FOREIGN_PORT 7001
#define OURS_PORT 7002

static meshlink_handle_t *open_mesh(const char *suffix, const char *name, dev_class_t devclass) {
	char *dir;

	assert(asprintf(&dir, "%s_conf.%s", PREFIX, suffix) > 0);
	assert(meshlink_destroy(dir));
	meshlink_handle_t *mesh = meshlink_open(dir, name, PREFIX, devclass);
	assert(mesh);
	free(dir);
	meshlink_enable_discovery(mesh, false);
	return mesh;
}

/* True when node has a recent address ip:port. */
static bool knows_address(meshlink_handle_t *mesh, meshlink_node_t *node, const char *ip, int port) {
	devtool_node_status_t status;
	bool found = false;

	memset(&status, 0, sizeof status);
	devtool_get_node_status(mesh, node, &status);

	for(size_t i = 0; i < status.recent_count; i++) {
		if(addr_is(&status.recent[i], ip, port)) {
			found = true;
		}
	}

	devtool_free_node_status(&status);
	return found;
}

int main(void) {
	meshlink_set_log_cb(NULL, MESHLINK_DEBUG, log_cb);

	/* a knows b. other is a node of another mesh that is also called b. */
	meshlink_handle_t *a = open_mesh("a", "a", DEV_CLASS_BACKBONE);
	meshlink_handle_t *b = open_mesh("b", "b", DEV_CLASS_STATIONARY);
	meshlink_handle_t *other = open_mesh("other", "b", DEV_CLASS_STATIONARY);

	join_meshlink_peer(a, b);
	meshlink_stop(a);

	meshlink_node_t *b_at_a = meshlink_get_node(a, "b");
	assert(b_at_a);

	char *ours = meshlink_get_fingerprint(a, b_at_a);
	char *foreign = meshlink_get_fingerprint(other, meshlink_get_self(other));
	assert(ours && foreign);
	assert(strcmp(ours, foreign));

	struct sockaddr_in foreign_from = ipv4(FOREIGN_IP, 0);
	struct sockaddr_in ours_from = ipv4(OURS_IP, 0);

	// Test case #1: the other mesh's b is not learned as a's b

	assert(!devtool_discovery_response(a, "b", foreign, (struct sockaddr *)&foreign_from, FOREIGN_PORT));
	assert(!knows_address(a, b_at_a, FOREIGN_IP, FOREIGN_PORT));

	// Test case #2: a response that announces no key is not learned either

	assert(!devtool_discovery_response(a, "b", NULL, (struct sockaddr *)&foreign_from, FOREIGN_PORT));
	assert(!knows_address(a, b_at_a, FOREIGN_IP, FOREIGN_PORT));

	// Test case #3: our b, announcing its own key, is learned

	assert(devtool_discovery_response(a, "b", ours, (struct sockaddr *)&ours_from, OURS_PORT));
	assert(knows_address(a, b_at_a, OURS_IP, OURS_PORT));

	free(ours);
	free(foreign);
	meshlink_close(other);
	meshlink_close(b);
	meshlink_close(a);
	return 0;
}
