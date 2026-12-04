/* utcp unit test: a peer that comes back gets the unacknowledged data at once.

   Two utcp instances are joined by in-memory queues that drop everything while the
   peer is away. A has data outstanding when B leaves, and retransmits it while B is
   away, which backs its timer off. B also left with a byte of its own that A had
   received but whose acknowledgement B never got.

   When B is back, B retransmits its own byte. That duplicate acknowledges nothing
   new, and it can reach A before A's next utcp_timeout(). A must still send its data
   to B right away, not one retransmit timeout later. Two ways back:

   - reachable: meshlink calls utcp_offline(false) on A at the reachable transition.
     Over the meta connection, B's duplicate can come in the same read as the edge
     that made B reachable.
   - new key: data can flow only once the node key is renegotiated. meshlink calls
     utcp_reset_timers() on A when the SPTPS handshake completes, from inside the
     SPTPS receive path. B's duplicate can come right after it, in the same pass. */
#ifdef NDEBUG
#undef NDEBUG
#endif

#include "system.h"
#include <assert.h>
#include <string.h>
#include <time.h>

#include "utcp_priv.h"

#define SERVER_PORT 7
#define QUEUE_LEN 64

/* A's timer still has at least this long to run when B comes back. */
#define MIN_TIMER_LEFT_USEC 1500000L
/* B must have A's data this soon after the return. */
#define MAX_RETURN_TO_DELIVERY_USEC 200000L
#define GIVE_UP_USEC 5000000L
#define STEP_USEC 5000

/* utcp's own clock, as src/utcp.c picks it. */
#if defined(CLOCK_MONOTONIC_RAW) && defined(__x86_64__)
#define TEST_CLOCK CLOCK_MONOTONIC_RAW
#else
#define TEST_CLOCK CLOCK_MONOTONIC
#endif

struct packet {
	uint8_t data[2048];
	size_t len;
};

struct endpoint {
	struct utcp *utcp;
	struct endpoint *peer;
	struct utcp_connection *conn;

	struct packet inbox[QUEUE_LEN];
	unsigned head;
	unsigned tail;

	char received[64];
	size_t nreceived;

	unsigned draws;
};

/* B is away: nothing gets to or from it. */
static bool b_away;
static struct endpoint *b_endpoint;

static ssize_t on_recv(struct utcp_connection *c, const void *data, size_t len) {
	struct endpoint *ep = c->priv;

	if(data && len) {
		assert(ep->nreceived + len <= sizeof(ep->received));
		memcpy(ep->received + ep->nreceived, data, len);
		ep->nreceived += len;
	}

	return len;
}

static void on_accept(struct utcp_connection *c, uint16_t port) {
	assert(port == SERVER_PORT);

	struct endpoint *ep = c->utcp->priv;
	ep->conn = c;
	utcp_accept(c, on_recv, ep);
}

static ssize_t on_send(struct utcp *utcp, const void *data, size_t len) {
	struct endpoint *ep = utcp->priv;
	struct endpoint *peer = ep->peer;

	assert(len <= sizeof(peer->inbox[0].data));

	if(b_away && (ep == b_endpoint || peer == b_endpoint)) {
		return len;
	}

	assert(peer->tail - peer->head < QUEUE_LEN);
	struct packet *p = &peer->inbox[peer->tail++ % QUEUE_LEN];
	memcpy(p->data, data, len);
	p->len = len;
	return len;
}

static uint32_t on_random(struct utcp *utcp, uint32_t max) {
	struct endpoint *ep = utcp->priv;
	return (0x1234u + ep->draws++) % max;
}

static void deliver(struct endpoint *ep) {
	while(ep->head != ep->tail) {
		struct packet *p = &ep->inbox[ep->head++ % QUEUE_LEN];
		utcp_recv(ep->utcp, p->data, p->len);
	}
}

static void pump(struct endpoint *a, struct endpoint *b) {
	while(a->head != a->tail || b->head != b->tail) {
		deliver(a);
		deliver(b);
	}
}

static void step(struct endpoint *a, struct endpoint *b) {
	utcp_timeout(a->utcp);
	utcp_timeout(b->utcp);
	pump(a, b);
}

static long usec_since(const struct timespec *from) {
	struct timespec now;
	clock_gettime(TEST_CLOCK, &now);
	return (now.tv_sec - from->tv_sec) * 1000000L + (now.tv_nsec - from->tv_nsec) / 1000L;
}

/* Microseconds until c's retransmit timer fires, -1 when it is not armed. */
static long rtrx_in_usec(const struct utcp_connection *c) {
	if(!c->rtrx_timeout.tv_sec && !c->rtrx_timeout.tv_nsec) {
		return -1;
	}

	struct timespec now;
	clock_gettime(TEST_CLOCK, &now);
	return (c->rtrx_timeout.tv_sec - now.tv_sec) * 1000000L + (c->rtrx_timeout.tv_nsec - now.tv_nsec) / 1000L;
}

static void scenario(bool new_key) {
	static struct endpoint a, b;

	memset(&a, 0, sizeof(a));
	memset(&b, 0, sizeof(b));
	b_away = false;

	a.utcp = utcp_init(NULL, NULL, on_send, on_random, &a);
	b.utcp = utcp_init(on_accept, NULL, on_send, on_random, &b);
	assert(a.utcp && b.utcp);
	a.peer = &b;
	b.peer = &a;
	b_endpoint = &b;

	a.conn = utcp_connect(a.utcp, SERVER_PORT, on_recv, &a);
	assert(a.conn);
	pump(&a, &b);
	assert(b.conn);
	assert(utcp_connection_established(a.conn));

	// B sends a byte. A gets it, but its acknowledgement is lost: B leaves first.

	assert(utcp_send(b.conn, "x", 1) == 1);
	deliver(&a);
	assert(a.nreceived == 1);

	b_away = true;
	b.head = b.tail;

	utcp_offline(a.utcp, true);
	utcp_offline(b.utcp, true);

	// A writes while B is away, and retransmits until its timer has backed off.

	assert(utcp_send(a.conn, "outage", 6) == 6);

	bool backed_off = false;

	for(long waited = 0; waited < GIVE_UP_USEC && !backed_off; waited += STEP_USEC) {
		step(&a, &b);
		backed_off = rtrx_in_usec(a.conn) >= MIN_TIMER_LEFT_USEC;

		if(!backed_off) {
			usleep(STEP_USEC);
		}
	}

	assert(backed_off);
	assert(a.conn->snd.last - a.conn->snd.una == 6);
	assert(b.nreceived == 0);

	struct timespec returned;

	if(!new_key) {
		/* B is back. It retransmits its own byte at its return. That duplicate reaches
		   A right after A's reachable transition, before A's next utcp_timeout(). */

		b_away = false;
		utcp_offline(b.utcp, false);
		utcp_timeout(b.utcp);
		assert(a.head != a.tail);

		clock_gettime(TEST_CLOCK, &returned);
		utcp_offline(a.utcp, false);

		// The backoff is reset: the next retransmit is at most the initial timeout away.

		assert(rtrx_in_usec(a.conn) <= START_RTO);
	} else {
		/* Both are reachable again, but nothing gets through until the node key is
		   renegotiated: the retransmits at the reachable transition are lost. */

		utcp_offline(b.utcp, false);
		utcp_offline(a.utcp, false);
		step(&a, &b);

		/* The handshake completes. B retransmits its own byte, and that duplicate
		   reaches A right after A's handshake completion, before A's next
		   utcp_timeout(). */

		b_away = false;
		utcp_reset_timers(b.utcp);
		utcp_timeout(b.utcp);
		assert(a.head != a.tail);

		clock_gettime(TEST_CLOCK, &returned);
		utcp_reset_timers(a.utcp);

		// The backoff is reset.

		assert(a.conn->rto <= START_RTO);
	}

	deliver(&a);
	pump(&a, &b);

	while(b.nreceived < 6 && usec_since(&returned) < GIVE_UP_USEC) {
		step(&a, &b);

		if(b.nreceived < 6) {
			usleep(STEP_USEC);
		}
	}

	long usec = usec_since(&returned);
	fprintf(stderr, "%s: A's outstanding data reached B %ld ms after B was back\n", new_key ? "new key" : "reachable", usec / 1000);

	assert(b.nreceived == 6);
	assert(memcmp(b.received, "outage", 6) == 0);
	assert(usec < MAX_RETURN_TO_DELIVERY_USEC);

	// B's byte was not delivered twice.

	assert(a.nreceived == 1);

	utcp_exit(a.utcp);
	utcp_exit(b.utcp);
}

int main(void) {
	scenario(false);
	scenario(true);
	return 0;
}
