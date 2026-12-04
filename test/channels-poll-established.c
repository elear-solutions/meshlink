/* The opener of a channel sets its poll callback only after the SYNACK has arrived. The
   callback must still get the establishment poll, for a UDP channel as for a TCP one,
   without the peer sending anything on the channel. Setting the send buffer before the
   callback must not drop it either. And a TCP channel with no room to send, whose send
   buffer then grows, must get its poll at once. */
#ifdef NDEBUG
#undef NDEBUG
#endif

#include "system.h"
#include <assert.h>
#include <string.h>

#include "meshlink_internal.h"
#include "utils.h"
#include "utcp.h"

#define PORT 7
#define PREFIX "channels_poll_established"

/* The poll must follow the callback being set by less than this. */
#define MAX_SET_TO_POLL_MSEC 500L
/* The send buffer grows when the loop's next timer is at least this far away... */
#define MIN_LOOP_SLEEP_MSEC 600L
/* ...and the poll must follow by less than this. */
#define MAX_GROW_TO_POLL_MSEC 300L

/* The event loop's clock, as src/event.c picks it. */
#if defined(CLOCK_MONOTONIC_RAW) && defined(__x86_64__)
#define LOOP_CLOCK CLOCK_MONOTONIC_RAW
#else
#define LOOP_CLOCK CLOCK_MONOTONIC
#endif

static struct sync_flag b_accept_flag;
static struct sync_flag a_poll_flag;
static size_t a_poll_len;
static unsigned b_received;

static long msec_between(const struct timespec *from, const struct timespec *to) {
	return (to->tv_sec - from->tv_sec) * 1000L + (to->tv_nsec - from->tv_nsec) / 1000000L;
}

static void b_receive_cb(meshlink_handle_t *mesh, meshlink_channel_t *channel, const void *data, size_t len) {
	(void)mesh;
	(void)channel;
	(void)data;

	if(len) {
		b_received++;
	}
}

static bool b_listen_cb(meshlink_handle_t *mesh, meshlink_node_t *node, uint16_t port) {
	(void)mesh;
	(void)node;

	return port == PORT;
}

/* b accepts and never sends anything on the channel. */
static bool b_accept_cb(meshlink_handle_t *mesh, meshlink_channel_t *channel, uint16_t port, const void *data, size_t len) {
	(void)port;
	(void)data;
	(void)len;

	meshlink_set_channel_receive_cb(mesh, channel, b_receive_cb);
	set_sync_flag(&b_accept_flag, true);
	return true;
}

static void a_poll_cb(meshlink_handle_t *mesh, meshlink_channel_t *channel, size_t len) {
	meshlink_set_channel_poll_cb(mesh, channel, NULL);
	a_poll_len = len;
	set_sync_flag(&a_poll_flag, true);
}

static bool established(meshlink_handle_t *mesh, meshlink_channel_t *channel) {
	pthread_mutex_lock(&mesh->mutex);
	bool result = utcp_connection_established(channel->c);
	pthread_mutex_unlock(&mesh->mutex);
	return result;
}

static void poll_after_synack(meshlink_handle_t *a, meshlink_node_t *b_node, uint32_t flags, bool set_sndbuf, const char *kind) {
	reset_sync_flag(&b_accept_flag);
	reset_sync_flag(&a_poll_flag);
	a_poll_len = 0;

	meshlink_channel_t *channel = meshlink_channel_open_ex(a, b_node, PORT, NULL, NULL, 0, flags);
	assert(channel);

	// No poll callback yet: wait until the SYNACK has made the channel established.

	assert(wait_sync_flag(&b_accept_flag, 10));

	bool up = false;

	for(int i = 0; i < 1000 && !up; i++) {
		up = established(a, channel);

		if(!up) {
			usleep(10000);
		}
	}

	assert(up);

	if(set_sndbuf) {
		meshlink_set_channel_sndbuf(a, channel, 65536);
	}

	struct timespec set_at, polled_at;
	clock_gettime(CLOCK_MONOTONIC, &set_at);
	meshlink_set_channel_poll_cb(a, channel, a_poll_cb);
	bool polled = wait_sync_flag(&a_poll_flag, 5);
	clock_gettime(CLOCK_MONOTONIC, &polled_at);

	fprintf(stderr, "%s channel: poll %s %ld ms after the callback was set\n", kind, polled ? "delivered" : "not delivered", msec_between(&set_at, &polled_at));
	assert(polled);
	assert(a_poll_len > 0);
	assert(msec_between(&set_at, &polled_at) < MAX_SET_TO_POLL_MSEC);

	meshlink_channel_close(a, channel);
}

/* Milliseconds until mesh's loop fires its next timer, which is when a loop parked in
   pselect() wakes up unless something else wakes it. */
static long loop_next_timer_msec(meshlink_handle_t *mesh) {
	pthread_mutex_lock(&mesh->mutex);
	assert(mesh->loop.timeouts.head);
	struct timespec next = ((timeout_t *)mesh->loop.timeouts.head->data)->tv;
	pthread_mutex_unlock(&mesh->mutex);

	struct timespec now;
	clock_gettime(LOOP_CLOCK, &now);
	return msec_between(&now, &next);
}

/* An established TCP channel has a poll callback but a send buffer of 0, so there is no
   poll. Growing the send buffer from another thread must deliver the poll at once, not
   when the loop next wakes up for a timer. */
static void poll_after_sndbuf_grow(meshlink_handle_t *a, meshlink_node_t *b_node) {
	reset_sync_flag(&b_accept_flag);
	reset_sync_flag(&a_poll_flag);
	a_poll_len = 0;

	meshlink_channel_t *channel = meshlink_channel_open_ex(a, b_node, PORT, NULL, NULL, 0, MESHLINK_CHANNEL_TCP);
	assert(channel);
	assert(wait_sync_flag(&b_accept_flag, 10));

	bool up = false;

	for(int i = 0; i < 1000 && !up; i++) {
		up = established(a, channel);

		if(!up) {
			usleep(10000);
		}
	}

	assert(up);

	meshlink_set_channel_sndbuf(a, channel, 0);
	meshlink_set_channel_poll_cb(a, channel, a_poll_cb);

	// No room to send, no poll. Grow the buffer while the loop has a long wait ahead.

	usleep(100000);
	assert(!check_sync_flag(&a_poll_flag));

	bool asleep = false;

	for(int i = 0; i < 1000 && !asleep; i++) {
		asleep = loop_next_timer_msec(a) >= MIN_LOOP_SLEEP_MSEC;

		if(!asleep) {
			usleep(5000);
		}
	}

	assert(asleep);
	assert(!check_sync_flag(&a_poll_flag));

	struct timespec set_at, polled_at;
	clock_gettime(CLOCK_MONOTONIC, &set_at);
	meshlink_set_channel_sndbuf(a, channel, 65536);
	bool polled = wait_sync_flag(&a_poll_flag, 5);
	clock_gettime(CLOCK_MONOTONIC, &polled_at);

	fprintf(stderr, "TCP channel, send buffer grown: poll %s %ld ms after the grow\n", polled ? "delivered" : "not delivered", msec_between(&set_at, &polled_at));
	assert(polled);
	assert(a_poll_len > 0);
	assert(msec_between(&set_at, &polled_at) < MAX_GROW_TO_POLL_MSEC);

	meshlink_channel_close(a, channel);
}

int main(void) {
	init_sync_flag(&b_accept_flag);
	init_sync_flag(&a_poll_flag);

	meshlink_set_log_cb(NULL, MESHLINK_DEBUG, log_cb);

	meshlink_handle_t *a, *b;
	open_meshlink_pair(&a, &b, PREFIX);

	meshlink_set_channel_listen_cb(b, b_listen_cb);
	meshlink_set_channel_accept_cb(b, b_accept_cb);

	start_meshlink_pair(a, b);

	meshlink_node_t *b_node = meshlink_get_node(a, "b");
	assert(b_node);

	poll_after_synack(a, b_node, MESHLINK_CHANNEL_UDP, false, "UDP");
	poll_after_synack(a, b_node, MESHLINK_CHANNEL_UDP, true, "UDP, send buffer set first,");
	poll_after_synack(a, b_node, MESHLINK_CHANNEL_TCP, false, "TCP");
	poll_after_synack(a, b_node, MESHLINK_CHANNEL_TCP, true, "TCP, send buffer set first,");
	poll_after_sndbuf_grow(a, b_node);

	assert(b_received == 0);

	close_meshlink_pair(a, b);
}
