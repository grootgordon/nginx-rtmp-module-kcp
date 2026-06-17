
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 ngx-kcp contributors
 *
 * ngx_rtmp_transport_kcp.c - KCP-backed ngx_rtmp_transport_ops_t and
 * the bridge that injects KCP sessions into the existing RTMP pipeline.
 *
 * Two responsibilities:
 *
 * 1. Transport ops (kcp_recv / kcp_send / kcp_close / kcp_get_fd):
 *    expose the per-session ring buffer (filled by ikcp_recv) to the RTMP
 *    protocol layer as if it were a normal socket.
 *
 * 2. ngx_rtmp_kcp_inject_into_rtmp(): create a fake ngx_connection_t
 *    (fd = -1 so nginx never tries to read it directly) and call the
 *    existing ngx_rtmp_init_connection() / ngx_rtmp_handshake() flow.
 *    The transport pointer on the session is set to our KCP ops, so all
 *    socket I/O is transparently routed through KCP.
 *
 * A per-session ngx_event_t timer drives ikcp_update() and drains
 * ikcp_recv() output into the ring buffer. When the ring buffer goes from
 * empty to non-empty we post the fake connection's read event to wake up
 * the RTMP recv loop.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

#include "ngx_rtmp.h"
#include "ngx_rtmp_transport.h"
#include "ngx_rtmp_kcp_module.h"

#include <ikcp.h>


extern ngx_rtmp_kcp_worker_ctx_t *ngx_rtmp_kcp_get_worker_ctx(void);


/* Forward decls from the handshake file. */
extern uint64_t ngx_rtmp_r64_be_to_host(uint64_t v);


/* ------- ring buffer helpers ------- */

static ngx_inline size_t
ngx_rtmp_kcp_ring_used(ngx_rtmp_kcp_session_t *s)
{
    size_t  used;

    used = (s->recv_end + s->recv_buf_size - s->recv_start) % s->recv_buf_size;
    return used;
}


static ngx_inline size_t
ngx_rtmp_kcp_ring_free(ngx_rtmp_kcp_session_t *s)
{
    return s->recv_buf_size - ngx_rtmp_kcp_ring_used(s) - 1;
}


/* Copy up to `size` bytes out of the ring buffer into `buf`. Returns the
 * number of bytes actually copied (0 if empty). */
static size_t
ngx_rtmp_kcp_ring_read(ngx_rtmp_kcp_session_t *s, u_char *buf, size_t size)
{
    size_t  used, first, second;

    used = ngx_rtmp_kcp_ring_used(s);
    if (used == 0 || size == 0) {
        return 0;
    }
    if (size > used) {
        size = used;
    }

    /* Two memcpy: from start to wrap, then from beginning. */
    first = s->recv_buf_size - s->recv_start;
    if (first > size) {
        first = size;
    }
    ngx_memcpy(buf, s->recv_buf + s->recv_start, first);

    if (first < size) {
        second = size - first;
        ngx_memcpy(buf + first, s->recv_buf, second);
    }

    s->recv_start = (s->recv_start + size) % s->recv_buf_size;
    return size;
}


/* Append `len` bytes to the ring buffer. Caller ensures space exists. */
static void
ngx_rtmp_kcp_ring_write(ngx_rtmp_kcp_session_t *s, const u_char *buf,
    size_t len)
{
    size_t  first, second;

    if (len == 0) {
        return;
    }

    first = s->recv_buf_size - s->recv_end;
    if (first > len) {
        first = len;
    }
    ngx_memcpy(s->recv_buf + s->recv_end, buf, first);

    if (first < len) {
        second = len - first;
        ngx_memcpy(s->recv_buf, buf + first, second);
    }

    s->recv_end = (s->recv_end + len) % s->recv_buf_size;
}


/* ------- transport ops ------- */

static ssize_t
ngx_rtmp_transport_kcp_recv(ngx_rtmp_session_t *s, u_char *buf, size_t size)
{
    ngx_rtmp_kcp_session_t  *ks;
    size_t                   n;

    if (s->transport == NULL || s->transport->priv == NULL) {
        return NGX_ERROR;
    }
    ks = s->transport->priv;

    n = ngx_rtmp_kcp_ring_read(ks, buf, size);
    if (n == 0) {
        /* No data ready: return NGX_AGAIN but DO NOT clear read->ready.
         * The RTMP layer reacts to NGX_AGAIN by calling ngx_handle_read_event,
         * which (with ready == 1 on kqueue/epoll) is a no-op and returns OK.
         * The per-session update timer re-posts the read event once the ring
         * buffer is replenished. Clearing ready here would make nginx reach
         * ngx_add_event() on the fake fd and crash. */
        ngx_log_debug4(NGX_LOG_DEBUG_RTMP, s->connection->log, 0,
            "kcp_recv: AGAIN conv=0x%08uxD ring_used=%uz peek=%d waitsnd=%d",
            ks->conv, ngx_rtmp_kcp_ring_used(ks),
            ks->kcp ? ikcp_peeksize(ks->kcp) : -1,
            ks->kcp ? ikcp_waitsnd(ks->kcp) : -1);
        return NGX_AGAIN;
    }

    ngx_log_debug4(NGX_LOG_DEBUG_RTMP, s->connection->log, 0,
        "kcp_recv: OK conv=0x%08uxD n=%uz ring_used=%zu size=%uz",
        ks->conv, n, ngx_rtmp_kcp_ring_used(ks), size);
    return (ssize_t) n;
}


static ssize_t
ngx_rtmp_transport_kcp_send(ngx_rtmp_session_t *s, u_char *buf, size_t len)
{
    ngx_rtmp_kcp_session_t  *ks;
    int                      ret;

    if (s->transport == NULL || s->transport->priv == NULL) {
        return NGX_ERROR;
    }
    ks = s->transport->priv;
    if (ks->kcp == NULL) {
        return NGX_ERROR;
    }

    /* Backpressure: if KCP has too many packets awaiting ACK, ask the caller
     * to retry later (matches DESIGN.md 6.7). DO NOT clear write->ready; the
     * update timer re-posts the write event so the RTMP output loop is retried
     * once ACKs drain. Clearing ready would route nginx to ngx_add_event() on
     * the fake fd. */
    if (ikcp_waitsnd(ks->kcp) > (int) ks->params.sndwnd * 2) {
        ngx_log_debug3(NGX_LOG_DEBUG_RTMP, s->connection->log, 0,
            "kcp_send: AGAIN conv=0x%08uxD len=%z waitsnd=%d",
            ks->conv, len, ikcp_waitsnd(ks->kcp));
        return NGX_AGAIN;
    }

    ret = ikcp_send(ks->kcp, (const char *) buf, (int) len);
    if (ret < 0) {
        ngx_log_error(NGX_LOG_ERR, s->connection->log, 0,
            "kcp: ikcp_send returned %d (len=%z)", ret, len);
        return NGX_ERROR;
    }

    /* Flush immediately so the datagram goes out without waiting for the
     * next ikcp_update tick. This trades a bit of CPU for lower latency. */
    ikcp_flush(ks->kcp);

    ngx_log_debug4(NGX_LOG_DEBUG_RTMP, s->connection->log, 0,
        "kcp_send: OK conv=0x%08uxD len=%z waitsnd=%d peek=%d",
        ks->conv, len, ikcp_waitsnd(ks->kcp), ikcp_peeksize(ks->kcp));

    return (ssize_t) len;
}


static void
ngx_rtmp_transport_kcp_close(ngx_rtmp_session_t *s)
{
    ngx_rtmp_kcp_worker_ctx_t  *ctx;
    ngx_rtmp_kcp_session_t     *ks;

    if (s->transport == NULL || s->transport->priv == NULL) {
        return;
    }
    ks = s->transport->priv;
    ctx = ngx_rtmp_kcp_get_worker_ctx();
    if (ctx != NULL) {
        ngx_rtmp_kcp_session_free(ctx, ks);
    }
    s->transport = NULL;
}


static ngx_int_t
ngx_rtmp_transport_kcp_get_fd(ngx_rtmp_session_t *s)
{
    (void)s;
    /* The KCP UDP fd is shared. Returning it here would let nginx try to
     * epoll it directly, which is wrong (the session has no fd of its own).
     * Return -1 to signal "no fd owned by this session". */
    return -1;
}


const ngx_rtmp_transport_ops_t  ngx_rtmp_transport_kcp_ops = {
    .recv   = ngx_rtmp_transport_kcp_recv,
    .send   = ngx_rtmp_transport_kcp_send,
    .close  = ngx_rtmp_transport_kcp_close,
    .get_fd = ngx_rtmp_transport_kcp_get_fd,
};


/* ------- per-session update timer ------- */

/*
 * Periodic timer that drives ikcp_update() and drains ikcp_recv() into the
 * session's receive ring buffer. When new data appears in the ring buffer,
 * we post the (fake) connection's read event to wake up the RTMP recv loop.
 *
 * The next firing is scheduled based on ikcp_check() to avoid burning CPU
 * when no work is pending.
 */
static void
ngx_rtmp_kcp_session_update_handler(ngx_event_t *ev)
{
    ngx_rtmp_kcp_session_t  *ks;
    ngx_rtmp_kcp_worker_ctx_t *ctx;
    ngx_connection_t         *fc;       /* the fake nginx connection */
    u_char                    tmp[65536];
    int                       peek, hr;
    ngx_msec_t                delay;
    ngx_uint_t                now;
    size_t                    free_space;
    int                       next;

    ks = ev->data;
    if (ks == NULL || ks->closed) {
        return;
    }
    ctx = ngx_rtmp_kcp_get_worker_ctx();
    if (ctx == NULL) {
        return;
    }

    now = (ngx_uint_t) ngx_current_msec;

    /*
     * Idle timeout (kcp_session_timeout). last_input_ms advances on every
     * KCP datagram for this session (see ngx_rtmp_kcp_drain_udp). If no
     * data has arrived for the configured window, finalize the RTMP session
     * so the session and its resources are reclaimed. This reclaims dead or
     * half-open peers that would otherwise count against kcp_max_sessions.
     *
     * ngx_rtmp_finalize_session() is deferred: it only sets c->destroyed and
     * posts the close via ngx_post_event(), so it is safe to call from this
     * timer. We return immediately and DO NOT re-arm the timer; the posted
     * close will run ngx_rtmp_kcp_session_free() on the next event-loop
     * iteration. (Subtraction is done in ngx_msec_int_t to tolerate the
     * ~49-day ngx_current_msec wrap, matching nginx's own timer logic.)
     */
    if (ctx->conf->session_timeout > 0
        && ks->rtmp_session != NULL
        && (ngx_msec_int_t) (now - ks->last_input_ms)
           >= (ngx_msec_int_t) ctx->conf->session_timeout)
    {
        ngx_log_error(NGX_LOG_INFO, ev->log, 0,
            "kcp: session conv=0x%08uxD idle %i ms >= timeout %i ms; "
            "finalizing", ks->conv,
            (ngx_msec_int_t) (now - ks->last_input_ms),
            (ngx_msec_int_t) ctx->conf->session_timeout);
        ngx_rtmp_finalize_session(ks->rtmp_session);
        return;
    }

    /* 1. Drive KCP. */
    ikcp_update(ks->kcp, now);

    /*
     * 1b. Proactively drain the shared UDP socket as a defense against
     *     missed kqueue events on macOS. Under kqueue EV_CLEAR semantics
     *     we have observed cases where, after a burst of media traffic,
     *     the UDP read event stops firing even though packets are still
     *     being delivered to the socket buffer. Polling the socket from
     *     the per-session update timer (which already fires at ~1 ms
     *     cadence under the low_latency profile) guarantees that
     *     incoming datagrams are fed into ikcp_input promptly regardless
     *     of whether kqueue delivered a read event.
     *
     *     The dispatcher inside ngx_rtmp_kcp_udp_read_handler routes
     *     datagrams by conv, so a single drain benefits all sessions.
     *     We call it from the per-session timer rather than a separate
     *     global timer to keep the change localized.
     */
    if (ctx->udp_conn != NULL && ctx->udp_conn->fd != (ngx_socket_t) -1) {
        extern void ngx_rtmp_kcp_drain_udp(ngx_rtmp_kcp_worker_ctx_t *ctx);
        ngx_rtmp_kcp_drain_udp(ctx);
    }

    /* 2. Drain ikcp_recv into the ring buffer without truncating messages.
     *    Peek the next message size first; if it does not fit, leave it in
     *    KCP for the next tick rather than dropping the tail (which would
     *    corrupt the RTMP byte stream). */
    free_space = ngx_rtmp_kcp_ring_free(ks);
    {
        size_t  drained = 0;
        int     msg_count = 0;
        while (free_space > 0) {
            peek = ikcp_peeksize(ks->kcp);
            if (peek <= 0) {
                break;  /* no complete message queued */
            }
            if ((size_t) peek > free_space) {
                break;  /* wait until the ring drains */
            }
            if (peek > (int) sizeof(tmp)) {
                /* Defensive: oversize message. Cap the copy to avoid stack
                 * overflow; with sane RTMP chunk sizes this never happens. */
                peek = (int) sizeof(tmp);
            }
            hr = ikcp_recv(ks->kcp, (char *) tmp, peek);
            if (hr <= 0) {
                break;
            }
            ngx_rtmp_kcp_ring_write(ks, tmp, (size_t) hr);
            free_space -= (size_t) hr;
            drained += (size_t) hr;
            msg_count++;
        }
        if (drained > 0) {
            ngx_log_debug5(NGX_LOG_DEBUG_RTMP, ev->log, 0,
                "kcp_update: drained conv=0x%08uxD bytes=%uz msgs=%d "
                "ring_used=%uz waitsnd=%d",
                ks->conv, drained, msg_count,
                ngx_rtmp_kcp_ring_used(ks), ikcp_waitsnd(ks->kcp));
        }
        (void) msg_count;
    }
    (void) tmp;

    fc = (ks->rtmp_session != NULL) ? ks->rtmp_session->connection : NULL;

    /* 3. Wake the RTMP recv loop when new data is available. */
    if (ngx_rtmp_kcp_ring_used(ks) > 0
        && fc != NULL && fc->read != NULL && !fc->read->closed)
    {
        fc->read->ready = 1;
        ngx_post_event(fc->read, &ngx_posted_events);
        ngx_log_debug2(NGX_LOG_DEBUG_RTMP, ev->log, 0,
            "kcp_update: POSTED read conv=0x%08uxD ring_used=%uz",
            ks->conv, ngx_rtmp_kcp_ring_used(ks));
    }

    /* 4. Wake the RTMP send loop when there is pending output that could
     *    not be flushed (e.g. queued while KCP was under backpressure). The
     *    standard ngx_rtmp_send_message() flushes directly when write is not
     *    active, so this only retries the backpressured tail. */
    if (fc != NULL && fc->write != NULL && !fc->write->closed
        && (ks->rtmp_session->out_pos != ks->rtmp_session->out_last
            || ks->rtmp_session->out_chain != NULL))
    {
        fc->write->ready = 1;
        ngx_post_event(fc->write, &ngx_posted_events);
    }

    /* 5. Re-arm the timer.
     *
     * We cap the delay at the profile interval (typically 10 ms) regardless
     * of what ikcp_check() returns. The reason: this timer also serves as
     * the UDP socket drain loop (step 1b above). ikcp_check() can return
     * a timestamp tens of seconds or minutes in the future when KCP has
     * no pending flush/retransmit/probe work; during that idle period the
     * timer would stop firing, incoming datagrams would accumulate in the
     * kernel UDP receive buffer, and eventually the socket buffer fills
     * and drops packets. By polling at the profile interval we guarantee
     * that ikcp_input() is fed promptly even when kqueue EV_CLEAR misses
     * fire. The CPU cost is negligible (a non-blocking recvfrom that
     * returns EAGAIN immediately when the socket is empty). */
    next = ikcp_check(ks->kcp, now);
    if (next <= 0 || (ngx_uint_t) next <= now) {
        delay = 1;
    } else {
        delay = (ngx_msec_t)((ngx_uint_t) next - now);
        if (delay > ks->params.interval) {
            delay = ks->params.interval;
        }
    }
    ngx_add_timer(ev, delay);
}


/* ------- RTMP pipeline injection ------- */

/*
 * Forward decl: the live RTMP listener's init code lives in ngx_rtmp_init.c.
 * We need a reference to the addr_conf of an existing RTMP listener so the
 * injected session can be tied to the same server{} block. We grab it from
 * the first listening port in the RTMP core main conf.
 */
static ngx_rtmp_addr_conf_t *
ngx_rtmp_kcp_pick_addr_conf(void)
{
    ngx_uint_t                  i;
    ngx_listening_t            *ls;
    ngx_rtmp_port_t            *port;

    /* Walk nginx's listening sockets to find one whose handler is
     * ngx_rtmp_init_connection; that's an RTMP TCP listener. */
    ls = ngx_cycle->listening.elts;
    for (i = 0; i < ngx_cycle->listening.nelts; i++) {
        if (ls[i].handler != ngx_rtmp_init_connection) {
            continue;
        }

        /*
         * ls.servers is an ngx_rtmp_port_t* (NOT an addr_conf_t*). This
         * mirrors ngx_rtmp_init_connection(), which does:
         *
         *     port = c->listening->servers;          // ngx_rtmp_port_t*
         *     addr = port->addrs;                    // ngx_rtmp_in_addr_t*
         *     addr_conf = &addr[0].conf;
         *
         * For the common single-address AF_INET listener we pick the first
         * address. (IPv6 would index ngx_rtmp_in6_addr_t; the single-addr
         * case is what the test config and most deployments use.)
         *
         * NB: a previous version of this helper returned
         * (ngx_rtmp_addr_conf_t*) ls[i].servers, a type-confusion that fed a
         * port struct where an addr_conf was expected; ngx_rtmp_init_session
         * then dereferenced garbage ctx->main_conf and crashed inside
         * ngx_rtmp_fire_event() on NGX_RTMP_CONNECT.
         */
        port = (ngx_rtmp_port_t *) ls[i].servers;
        if (port == NULL || port->naddrs == 0) {
            continue;
        }
        return &((ngx_rtmp_in_addr_t *) port->addrs)[0].conf;
    }
    return NULL;
}


/*
 * Create a fake ngx_connection_t for the KCP session and feed it into the
 * existing nginx-rtmp init pipeline.
 *
 * The connection carries a real fd (opened from /dev/null) that is never
 * registered with the event backend: its read/write events are held
 * permanently "ready" with active == 0, so ngx_handle_read_event() /
 * ngx_handle_write_event() (kqueue/epoll) skip ngx_add_event() and
 * ngx_close_connection()'s ngx_del_event() is guarded out. Wakeups are
 * delivered by ngx_post_event() from the per-session update timer, and all
 * RTMP socket I/O flows through the KCP transport ops installed below.
 *
 * ngx_rtmp_init_connection() is bypassed (it resolves addr_conf from
 * c->listening->servers, which our fake connection does not set); we call
 * ngx_rtmp_init_session() directly with the addr_conf grabbed from an
 * existing RTMP TCP listener.
 */
ngx_int_t
ngx_rtmp_kcp_inject_into_rtmp(ngx_rtmp_kcp_worker_ctx_t *ctx,
    ngx_rtmp_kcp_session_t *s)
{
    ngx_connection_t        *fake;
    ngx_pool_t              *pool;
    ngx_rtmp_session_t      *rs;
    ngx_rtmp_addr_conf_t    *addr_conf;
    ngx_event_t             *rev, *wev;
    int                      dummy_fd;

    /* We need an existing RTMP listener's addr_conf to inherit server
     * configuration (chunk size, applications, etc.). */
    addr_conf = ngx_rtmp_kcp_pick_addr_conf();
    if (addr_conf == NULL) {
        ngx_log_error(NGX_LOG_ERR, ctx->log, 0,
            "kcp: no RTMP TCP listener available; cannot inject KCP session");
        return NGX_ERROR;
    }

    /* Per-session pool; sized like nginx's default connection pool. */
    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, ctx->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    /*
     * nginx's ngx_get_connection rejects negative fd values (it bounds-checks
     * the fd against cycle->files_n, and -1 cast to unsigned overflows it).
     * Open a valid fd so we can grab a real connection slot.
     *
     * IMPORTANT: we keep this fd open for the lifetime of the session instead
     * of closing it and overwriting fd with -1. ngx_close_connection() (run
     * from ngx_rtmp_finalize_session()) short-circuits and returns early when
     * c->fd == -1, which would skip del_timer / ngx_free_connection / close
     * and leak both the timer and the connection slot. A real fd lets the
     * normal cleanup path run.
     *
     * The fd is never registered with the event backend: read/write events are
     * kept permanently "ready" (see below), and on kqueue/epoll
     * (NGX_USE_CLEAR_EVENT) ngx_handle_read_event()/ngx_handle_write_event()
     * skip ngx_add_event() whenever the event is already ready. Wakeups are
     * delivered exclusively via ngx_post_event() from the per-session update
     * timer. nginx never calls c->recv()/c->send() on this fd because every
     * RTMP I/O goes through the transport abstraction.
     */
    dummy_fd = open("/dev/null", O_RDONLY);
    if (dummy_fd < 0) {
        ngx_log_error(NGX_LOG_ERR, ctx->log, ngx_errno,
            "kcp: open(/dev/null) for fake connection failed");
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    fake = ngx_get_connection((ngx_socket_t) dummy_fd, ctx->log);
    if (fake == NULL) {
        close(dummy_fd);
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    fake->pool = pool;
    fake->log = ctx->log;
    fake->data = NULL;
    fake->fd = (ngx_socket_t) dummy_fd;   /* keep the real fd; see comment above */
    fake->type = SOCK_DGRAM;
    fake->sendfile = 0;
    fake->sndlowat = 0;
    fake->tcp_nodelay = 0;
    fake->tcp_nopush = 0;
#if (NGX_SSL)
    fake->ssl = NULL;
#endif
    fake->local_sockaddr = (struct sockaddr *) &s->peer_addr;

    /*
     * Initialize the read/write events. The contract for KCP connections is:
     *
     *   ready  == 1  (permanently)
     *   active == 0  (permanently)
     *
     * With ready asserted, ngx_handle_read_event()/ngx_handle_write_event()
     * (kqueue/epoll NGX_USE_CLEAR_EVENT) return NGX_OK without ever calling
     * ngx_add_event(), so the fake fd is never registered with the OS. With
     * active clear, the ngx_del_event() calls inside ngx_close_connection()
     * (guarded by `active || disabled`) are skipped too. The transport recv/
     * send ops below are responsible for NEVER clearing `ready` on NGX_AGAIN,
     * which would otherwise let nginx reach ngx_add_event() on fd and crash.
     *
     * Wakeups arrive solely via ngx_post_event() from the session update timer.
     */
    rev = fake->read;
    wev = fake->write;
    ngx_memzero(rev, sizeof(ngx_event_t));
    ngx_memzero(wev, sizeof(ngx_event_t));
    rev->data = fake;
    rev->log = fake->log;
    rev->ready = 1;
    rev->active = 0;
    rev->available = 0;
    rev->accept = 0;
    wev->data = fake;
    wev->log = fake->log;
    wev->ready = 1;
    wev->active = 0;

    /* Populate the client addr_text (used by the RTMP error-log handler) from
     * the KCP peer address so KCP sessions are identifiable in logs. */
    {
        u_char  *text;
        text = ngx_pnalloc(pool, NGX_SOCKADDR_STRLEN);
        if (text != NULL) {
            fake->addr_text.len = ngx_sock_ntop(
                (struct sockaddr *) &s->peer_addr, s->peer_len,
                text, NGX_SOCKADDR_STRLEN, 1);
            fake->addr_text.data = text;
        }
    }

    /* Bypass ngx_rtmp_init_connection because it tries to look up addr_conf
     * from the listening socket. We already have addr_conf. Call
     * ngx_rtmp_init_session directly, then start the handshake. */
    rs = ngx_rtmp_init_session(fake, addr_conf);
    if (rs == NULL) {
        /* dummy_fd is owned by `fake` once ngx_get_connection succeeded; on
         * this failure path nginx will not close it, so do it here. */
        close(dummy_fd);
        ngx_free_connection(fake);
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    /* Override the TCP transport with our KCP transport. */
    rs->transport->ops = &ngx_rtmp_transport_kcp_ops;
    rs->transport->priv = s;
    s->rtmp_session = rs;

    /* Start the RTMP server handshake. This calls ngx_rtmp_handshake_recv,
     * which will call our kcp_recv via the transport abstraction. */
    ngx_rtmp_handshake(rs);

    /* Arm the per-session update timer. Initial interval = profile interval. */
    s->update_ev.data = s;
    s->update_ev.log = ctx->log;
    s->update_ev.handler = ngx_rtmp_kcp_session_update_handler;
    s->update_ev.ready = 0;
    s->update_ev.active = 0;
    ngx_add_timer(&s->update_ev, s->params.interval);

    ngx_log_error(NGX_LOG_INFO, ctx->log, 0,
        "kcp: session conv=0x%08uxD injected into RTMP pipeline", s->conv);

    return NGX_OK;
}
