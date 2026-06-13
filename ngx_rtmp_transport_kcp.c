
/*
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
        /* No data ready; signal would-block by setting read->ready=0 and
         * returning NGX_AGAIN. The update timer will re-arm us when the
         * ring buffer is replenished. */
        if (s->connection && s->connection->read) {
            s->connection->read->ready = 0;
        }
        return NGX_AGAIN;
    }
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

    /* Backpressure: if KCP has too many packets awaiting ACK, ask the
     * caller to retry later. This matches DESIGN.md 6.7. */
    if (ikcp_waitsnd(ks->kcp) > (int) ks->params.sndwnd * 2) {
        if (s->connection && s->connection->write) {
            s->connection->write->ready = 0;
        }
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
    u_char                    tmp[65536];
    int                       hr;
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

    /* 1. Drive KCP. */
    ikcp_update(ks->kcp, now);

    /* 2. Drain ikcp_recv into the ring buffer while space permits. */
    free_space = ngx_rtmp_kcp_ring_free(ks);
    while (free_space > 0) {
        hr = ikcp_recv(ks->kcp, (char *) tmp, sizeof(tmp));
        if (hr <= 0) {
            break;  /* -3 = EAGAIN (no complete message) */
        }
        if ((size_t) hr > free_space) {
            /* Should not happen with our buffer sizing; drop excess. */
            hr = (int) free_space;
        }
        ngx_rtmp_kcp_ring_write(ks, tmp, (size_t) hr);
        free_space -= (size_t) hr;
    }

    /* 3. If the ring buffer now has data, wake the RTMP recv loop. We do
     * this by posting the fake connection's read event if it's waiting. */
    if (ngx_rtmp_kcp_ring_used(ks) > 0 && ks->rtmp_session != NULL
        && ks->rtmp_session->connection != NULL
        && ks->rtmp_session->connection->read != NULL)
    {
        ks->rtmp_session->connection->read->ready = 1;
        ngx_post_event(ks->rtmp_session->connection->read,
            &ngx_posted_events);
    }

    /* 4. Re-arm the timer using ikcp_check() for precision. */
    next = ikcp_check(ks->kcp, now);
    if (next <= 0 || (ngx_uint_t) next <= now) {
        delay = 1;
    } else {
        delay = (ngx_msec_t)((ngx_uint_t) next - now);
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

    /* Walk nginx's listening sockets to find one whose handler is
     * ngx_rtmp_init_connection; that's an RTMP TCP listener. */
    ls = ngx_cycle->listening.elts;
    for (i = 0; i < ngx_cycle->listening.nelts; i++) {
        if (ls[i].handler == ngx_rtmp_init_connection) {
            return (ngx_rtmp_addr_conf_t *) ls[i].servers;
        }
    }
    return NULL;
}


/*
 * Create a fake ngx_connection_t for the KCP session and feed it into the
 * existing nginx-rtmp init pipeline. The fd is set to -1 so nginx never
 * attempts to register it with epoll/kqueue directly; we manually post the
 * read/write events from the session update timer.
 *
 * The transport pointer on the resulting RTMP session is overridden to
 * point at the KCP ops, so all RTMP socket I/O flows through us.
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
     * against cycle->files_n). Open a dummy fd we can immediately close after
     * grabbing the connection slot. The fd is replaced with -1 inside the
     * connection so nginx never tries to epoll it directly.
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

    /* Close the dummy fd immediately; we keep only the connection slot. */
    close(dummy_fd);
    /* Mark the fd as invalid so nginx event ops never touch it. */
    fake->fd = (ngx_socket_t) -1;

    fake->pool = pool;
    fake->log = ctx->log;
    fake->data = NULL;
    fake->fd = (ngx_socket_t) -1;
    fake->type = SOCK_DGRAM;
    fake->sendfile = 0;
    fake->sndlowat = 0;
    fake->tcp_nodelay = 0;
    fake->tcp_nopush = 0;
#if (NGX_SSL)
    fake->ssl = NULL;
#endif
    fake->local_sockaddr = (struct sockaddr *) &s->peer_addr;

    /* Allocate fake read/write events. ngx_get_connection gives us these
     * but they share storage with the connection slot; ensure they are
     * initialized so ngx_add_event/ngx_del_event don't blow up if invoked. */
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

    /* Bypass ngx_rtmp_init_connection because it tries to look up addr_conf
     * from the listening socket. We already have addr_conf. Call
     * ngx_rtmp_init_session directly, then start the handshake. */
    rs = ngx_rtmp_init_session(fake, addr_conf);
    if (rs == NULL) {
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
