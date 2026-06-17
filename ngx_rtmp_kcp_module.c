
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 ngx-kcp contributors
 *
 * ngx_rtmp_kcp_module.c - Core module that owns the KCP UDP listener.
 *
 * Responsibilities:
 *   1. Parse kcp_* directives and resolve profile presets.
 *   2. On worker init_process: open the UDP listening socket, register it
 *      with the nginx event loop, and allocate the session hash table.
 *   3. On inbound UDP datagrams: dispatch HELLO handshake packets vs.
 *      KCP data packets (by inspecting the KRTM magic vs. the KCP conv
 *      header).
 *   4. Provide session-pool bookkeeping (find/insert/remove/conv-allocate).
 *
 * When the kcp_listen directive is absent this module does nothing beyond
 * config parsing; the TCP path is completely unaffected.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "ngx_rtmp.h"
#include "ngx_rtmp_transport.h"
#include "ngx_rtmp_kcp_module.h"
#include "kcp_rtmp_proto.h"

#include <openssl/hmac.h>
#include <openssl/sha.h>


/*
 * We need access to the per-worker context from the UDP read handler and
 * from the transport ops. We store it in a process-global pointer because
 * nginx workers are single-threaded; this is the same pattern nginx uses
 * for many module-specific globals.
 */
static ngx_rtmp_kcp_worker_ctx_t  *ngx_rtmp_kcp_worker_ctx = NULL;


/* ------- config directive handlers ------- */

static void *ngx_rtmp_kcp_create_conf(ngx_conf_t *cf);
static char *ngx_rtmp_kcp_listen_directive(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_rtmp_kcp_profile_directive(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_rtmp_kcp_init_process(ngx_cycle_t *cycle);
static void ngx_rtmp_kcp_exit_process(ngx_cycle_t *cycle);
static ngx_int_t ngx_rtmp_kcp_bootstrap_listener(ngx_cycle_t *cycle);

/* Set to 1 once the listener has been brought up (idempotent guard). */
static ngx_uint_t  ngx_rtmp_kcp_listener_started = 0;
static ngx_rtmp_kcp_main_conf_t *ngx_rtmp_kcp_resolved_conf = NULL;


static ngx_command_t  ngx_rtmp_kcp_commands[] = {

    { ngx_string("kcp_listen"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_rtmp_kcp_listen_directive,
      NGX_RTMP_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("kcp_profile"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_rtmp_kcp_profile_directive,
      NGX_RTMP_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("kcp_secret"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_RTMP_SRV_CONF_OFFSET,
      offsetof(ngx_rtmp_kcp_main_conf_t, secret),
      NULL },

    { ngx_string("kcp_max_sessions"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_RTMP_SRV_CONF_OFFSET,
      offsetof(ngx_rtmp_kcp_main_conf_t, max_sessions),
      NULL },

    { ngx_string("kcp_session_timeout"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_RTMP_SRV_CONF_OFFSET,
      offsetof(ngx_rtmp_kcp_main_conf_t, session_timeout),
      NULL },

    { ngx_string("kcp_sndbuf"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_RTMP_SRV_CONF_OFFSET,
      offsetof(ngx_rtmp_kcp_main_conf_t, sndbuf),
      NULL },

    { ngx_string("kcp_rcvbuf"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_RTMP_SRV_CONF_OFFSET,
      offsetof(ngx_rtmp_kcp_main_conf_t, rcvbuf),
      NULL },

      ngx_null_command
};


static ngx_rtmp_module_t  ngx_rtmp_kcp_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */
    NULL,                                  /* create main conf */
    NULL,                                  /* init main conf */
    ngx_rtmp_kcp_create_conf,              /* create srv conf (kcp_* per server) */
    NULL,                                  /* merge srv conf (defaults below) */
    NULL,                                  /* create app conf */
    NULL                                   /* merge app conf */
};


/*
 * Register as an RTMP module so we can use NGX_RTMP_MAIN_CONF machinery
 * for config storage. We don't need a separate core module type; using
 * NGX_RTMP_MODULE works because the directives are inside the rtmp{} block.
 */
ngx_module_t  ngx_rtmp_kcp_module = {
    NGX_MODULE_V1,
    &ngx_rtmp_kcp_module_ctx,             /* module context */
    ngx_rtmp_kcp_commands,                /* module directives */
    NGX_RTMP_MODULE,                      /* module type */
    NULL,                                 /* init master */
    NULL,                                 /* init module */
    ngx_rtmp_kcp_init_process,            /* init process */
    NULL,                                 /* init thread */
    NULL,                                 /* exit thread */
    ngx_rtmp_kcp_exit_process,            /* exit process */
    NULL,                                 /* exit master */
    NGX_MODULE_V1_PADDING
};


/* ------- profile resolution ------- */

static void
ngx_rtmp_kcp_apply_profile(ngx_rtmp_kcp_main_conf_t *conf,
    ngx_rtmp_kcp_profile_t p)
{
    switch (p) {
    case NGX_RTMP_KCP_PROFILE_LOW_LATENCY:
        conf->params.nodelay  = 1;
        conf->params.interval = 10;
        conf->params.resend   = 2;
        conf->params.nc       = 1;
        conf->params.sndwnd   = 256;
        conf->params.rcvwnd   = 256;
        conf->params.mtu      = 1400;
        break;
    case NGX_RTMP_KCP_PROFILE_BALANCE:
        conf->params.nodelay  = 1;
        conf->params.interval = 20;
        conf->params.resend   = 2;
        conf->params.nc       = 1;
        conf->params.sndwnd   = 512;
        conf->params.rcvwnd   = 512;
        conf->params.mtu      = 1400;
        break;
    case NGX_RTMP_KCP_PROFILE_THROUGHPUT:
        conf->params.nodelay  = 0;
        conf->params.interval = 40;
        conf->params.resend   = 0;
        conf->params.nc       = 0;
        conf->params.sndwnd   = 1024;
        conf->params.rcvwnd   = 1024;
        conf->params.mtu      = 1400;
        break;
    }
}


static ngx_rtmp_kcp_profile_t
ngx_rtmp_kcp_profile_lookup(const ngx_str_t *name)
{
    if (name->len == sizeof("low_latency") - 1 &&
        ngx_memcmp(name->data, "low_latency", name->len) == 0)
    {
        return NGX_RTMP_KCP_PROFILE_LOW_LATENCY;
    }
    if (name->len == sizeof("balance") - 1 &&
        ngx_memcmp(name->data, "balance", name->len) == 0)
    {
        return NGX_RTMP_KCP_PROFILE_BALANCE;
    }
    if (name->len == sizeof("throughput") - 1 &&
        ngx_memcmp(name->data, "throughput", name->len) == 0)
    {
        return NGX_RTMP_KCP_PROFILE_THROUGHPUT;
    }
    return NGX_RTMP_KCP_PROFILE_LOW_LATENCY;
}


/* ------- config callbacks ------- */

static void *
ngx_rtmp_kcp_create_conf(ngx_conf_t *cf)
{
    ngx_rtmp_kcp_main_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_rtmp_kcp_main_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->enable = NGX_CONF_UNSET;
    conf->listen_port = NGX_CONF_UNSET_UINT;
    conf->max_sessions = NGX_CONF_UNSET_UINT;
    conf->session_timeout = NGX_CONF_UNSET_MSEC;
    conf->sndbuf = NGX_CONF_UNSET_SIZE;
    conf->rcvbuf = NGX_CONF_UNSET_SIZE;

    return conf;
}


/*
 * Because we share the NGX_RTMP_MAIN_CONF slot inside the rtmp{} block but
 * our directives are server-scoped, nginx calls create_conf for each server{}
 * block. We don't implement merging; users should set all kcp_* directives in
 * the server block that needs KCP. Defaults are applied in init_process via
 * ngx_rtmp_kcp_finalize_conf.
 */


static char *
ngx_rtmp_kcp_listen_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_rtmp_kcp_main_conf_t  *kcf = conf;
    ngx_str_t                 *value;

    value = cf->args->elts;

    kcf->listen_port = ngx_atoi(value[1].data, value[1].len);
    if (kcf->listen_port == (ngx_uint_t) NGX_ERROR || kcf->listen_port == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "kcp: invalid port in '%V'", &value[1]);
        return NGX_CONF_ERROR;
    }
    kcf->enable = 1;

    return NGX_CONF_OK;
}


static char *
ngx_rtmp_kcp_profile_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_rtmp_kcp_main_conf_t  *kcf = conf;
    ngx_str_t                 *value;
    ngx_rtmp_kcp_profile_t     p;

    value = cf->args->elts;
    kcf->profile = value[1];

    p = ngx_rtmp_kcp_profile_lookup(&value[1]);
    ngx_rtmp_kcp_apply_profile(kcf, p);

    return NGX_CONF_OK;
}


/* ------- session hash table ------- */

static ngx_uint_t
ngx_rtmp_kcp_conv_hash(uint32_t conv, ngx_uint_t size)
{
    /* Simple multiplicative hash; good enough for conv distribution. */
    return (ngx_uint_t)((conv * 2654435761u) % size);
}


ngx_rtmp_kcp_session_t *
ngx_rtmp_kcp_find_session(ngx_rtmp_kcp_worker_ctx_t *ctx, uint32_t conv)
{
    ngx_uint_t                  h;
    ngx_rtmp_kcp_session_t     *s;

    h = ngx_rtmp_kcp_conv_hash(conv, ctx->hash_size);
    for (s = ctx->buckets[h]; s != NULL; s = s->next) {
        if (s->conv == conv) {
            return s;
        }
    }
    return NULL;
}


ngx_rtmp_kcp_session_t *
ngx_rtmp_kcp_find_session_by_addr(ngx_rtmp_kcp_worker_ctx_t *ctx,
    const struct sockaddr *addr, socklen_t addrlen)
{
    ngx_uint_t                  i;
    ngx_rtmp_kcp_session_t     *s;

    /* Linear scan over all buckets; acceptable at handshake rate. */
    for (i = 0; i < ctx->hash_size; i++) {
        for (s = ctx->buckets[i]; s != NULL; s = s->next) {
            if (s->peer_len == addrlen &&
                ngx_memcmp(&s->peer_addr, addr, addrlen) == 0)
            {
                return s;
            }
        }
    }
    return NULL;
}


uint32_t
ngx_rtmp_kcp_allocate_conv(ngx_rtmp_kcp_worker_ctx_t *ctx)
{
    uint32_t  conv;

    /* Monotonic allocator starting at 1; 0 is reserved for "unassigned". */
    do {
        conv = ctx->next_conv++;
        if (ctx->next_conv == 0) {
            ctx->next_conv = 1;
        }
    } while (conv == 0 || ngx_rtmp_kcp_find_session(ctx, conv) != NULL);

    return conv;
}


ngx_int_t
ngx_rtmp_kcp_session_insert(ngx_rtmp_kcp_worker_ctx_t *ctx,
    ngx_rtmp_kcp_session_t *s)
{
    ngx_uint_t  h;

    h = ngx_rtmp_kcp_conv_hash(s->conv, ctx->hash_size);
    s->next = ctx->buckets[h];
    ctx->buckets[h] = s;
    ctx->active_sessions++;
    return NGX_OK;
}


void
ngx_rtmp_kcp_session_remove(ngx_rtmp_kcp_worker_ctx_t *ctx,
    ngx_rtmp_kcp_session_t *s)
{
    ngx_uint_t                  h;
    ngx_rtmp_kcp_session_t     *cur, *prev;

    h = ngx_rtmp_kcp_conv_hash(s->conv, ctx->hash_size);
    prev = NULL;
    for (cur = ctx->buckets[h]; cur != NULL; cur = cur->next) {
        if (cur == s) {
            if (prev == NULL) {
                ctx->buckets[h] = cur->next;
            } else {
                prev->next = cur->next;
            }
            if (ctx->active_sessions > 0) {
                ctx->active_sessions--;
            }
            return;
        }
        prev = cur;
    }
}


void
ngx_rtmp_kcp_session_free(ngx_rtmp_kcp_worker_ctx_t *ctx,
    ngx_rtmp_kcp_session_t *s)
{
    ngx_pool_t  *spool;

    if (s->closed) {
        return;
    }
    s->closed = 1;

    if (s->update_ev.timer_set) {
        ngx_del_timer(&s->update_ev);
    }

    ngx_rtmp_kcp_session_remove(ctx, s);

    if (s->kcp) {
        ikcp_release(s->kcp);
        s->kcp = NULL;
    }

    /* The session struct lives in its own pool (s->pool); destroy it last,
     * after every field above has been read, because this frees s itself.
     * recv_buf is owned by the worker pool (ctx->pool), not this pool, and
     * is reclaimed at worker exit. */
    spool = s->pool;
    if (spool != NULL) {
        s->pool = NULL;
        ngx_destroy_pool(spool);
    }
}


/* ------- UDP packet reception ------- */

/*
 * Drain all pending datagrams from the shared UDP socket and route each
 * to the handshake path or the appropriate session's ikcp_input. This is
 * invoked both from the nginx kqueue read event handler and from the
 * per-session KCP update timer (see ngx_rtmp_transport_kcp.c) as a
 * defense against missed kqueue events on macOS.
 *
 * Idempotent: safe to call when no data is available; each call performs
 * a complete drain via non-blocking recvfrom.
 */
void
ngx_rtmp_kcp_drain_udp(ngx_rtmp_kcp_worker_ctx_t *ctx)
{
    u_char                      buf[65536];
    struct sockaddr_storage     src;
    socklen_t                   srclen;
    ssize_t                     n;
    uint32_t                    conv;
    ngx_rtmp_kcp_session_t     *s;
    ngx_connection_t           *c;

    if (ctx == NULL || ctx->udp_conn == NULL) {
        return;
    }

    c = ctx->udp_conn;

    for ( ;; ) {
        srclen = sizeof(src);
        n = recvfrom(c->fd, buf, sizeof(buf), 0,
                     (struct sockaddr *) &src, &srclen);

        if (n < 0) {
            /* EAGAIN / EWOULDBLOCK: nothing left to drain. Any other
             * errno is logged once but does not terminate the worker. */
            if (ngx_errno != NGX_EAGAIN) {
                ngx_log_error(NGX_LOG_ERR, c->log, ngx_errno,
                    "kcp: recvfrom failed in drain_udp");
            }
            break;
        }
        if (n == 0) {
            continue;
        }

        ctx->total_bytes_recv += (uint64_t) n;

        /* Dispatch: HELLO handshake packets start with "KRTM". KCP data
         * packets start with a 4-byte conv in little-endian (KCP wire
         * format). Any KCP conv value whose bytes happen to spell "KRTM"
         * would be astronomically unlikely. */
        if (n >= 4 && krtmp_is_magic((const char *) buf)) {
            /* handshake path: HELLO (and retransmits). Implemented in
             * ngx_rtmp_kcp_handshake.c. */
            extern ngx_int_t ngx_rtmp_kcp_handle_hello(
                ngx_rtmp_kcp_worker_ctx_t *ctx,
                u_char *buf, ssize_t len,
                struct sockaddr *addr, socklen_t addrlen);

            ngx_rtmp_kcp_handle_hello(ctx, buf, n,
                                      (struct sockaddr *) &src, srclen);
            continue;
        }

        /* KCP data packet: extract conv (first 4 bytes, little-endian). */
        if (n < 4) {
            continue;
        }
        conv = (uint32_t) buf[0]
             | ((uint32_t) buf[1] << 8)
             | ((uint32_t) buf[2] << 16)
             | ((uint32_t) buf[3] << 24);

        s = ngx_rtmp_kcp_find_session(ctx, conv);
        if (s == NULL) {
            ngx_log_debug2(NGX_LOG_DEBUG_RTMP, c->log, 0,
                "kcp: datagram for unknown conv=0x%08uxD, len=%z", conv, n);
            continue;
        }

        if (ikcp_input(s->kcp, (const char *) buf, (long) n) < 0) {
            ngx_log_debug2(NGX_LOG_DEBUG_RTMP, c->log, 0,
                "kcp: ikcp_input error conv=0x%08uxD ret=%d",
                conv, (int) n);
            /* Don't tear down on a single bad input; KCP is tolerant. */
        } else {
            s->last_input_ms = ngx_current_msec;
            ngx_log_debug3(NGX_LOG_DEBUG_RTMP, c->log, 0,
                "kcp_input: conv=0x%08uxD len=%z waitsnd=%d",
                conv, n, ikcp_waitsnd(s->kcp));
        }
    }
}


/*
 * Callback invoked by nginx when the UDP listening socket is readable.
 * Delegates to ngx_rtmp_kcp_drain_udp which performs the actual work.
 * This handler runs in the nginx worker event loop, so it is non-blocking
 * and single-threaded per worker.
 */
static void
ngx_rtmp_kcp_udp_read_handler(ngx_event_t *ev)
{
    ngx_rtmp_kcp_worker_ctx_t  *ctx;
    ngx_connection_t           *c;

    c = ev->data;
    ctx = ev->data ? ((ngx_connection_t *) ev->data)->data : NULL;
    if (ctx == NULL) {
        ctx = ngx_rtmp_kcp_worker_ctx;
    }
    if (ctx == NULL) {
        return;
    }

    (void) c;  /* ctx already carries udp_conn */
    ngx_rtmp_kcp_drain_udp(ctx);
}


/* ------- listener lifecycle ------- */

/*
 * Open the UDP listening socket and register it with the nginx event loop.
 * Called from init_process. We bind to INADDR_ANY on the configured port;
 * supporting specific bind addresses is a future enhancement.
 */
static ngx_int_t
ngx_rtmp_kcp_open_udp(ngx_cycle_t *cycle, ngx_rtmp_kcp_worker_ctx_t *ctx,
    ngx_rtmp_kcp_main_conf_t *conf)
{
    int                        fd;
    struct sockaddr_in         addr;
    int                        flags;
    int                        rcvbuf, sndbuf;
    ngx_connection_t          *c;
    ngx_event_t               *rev;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
            "kcp: socket() failed");
        return NGX_ERROR;
    }

    flags = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,
                   (const void *) &flags, sizeof(flags)) == -1)
    {
        ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
            "kcp: SO_REUSEADDR failed");
    }

    if (conf->rcvbuf != (size_t) NGX_CONF_UNSET_SIZE && conf->rcvbuf > 0) {
        rcvbuf = (int) conf->rcvbuf;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
                       (const void *) &rcvbuf, sizeof(rcvbuf)) == -1)
        {
            ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                "kcp: SO_RCVBUF=%d failed", rcvbuf);
        }
    }
    if (conf->sndbuf != (size_t) NGX_CONF_UNSET_SIZE && conf->sndbuf > 0) {
        sndbuf = (int) conf->sndbuf;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF,
                       (const void *) &sndbuf, sizeof(sndbuf)) == -1)
        {
            ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                "kcp: SO_SNDBUF=%d failed", sndbuf);
        }
    }

    ngx_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t) conf->listen_port);

    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
            "kcp: bind() UDP %ui failed", conf->listen_port);
        ngx_close_socket(fd);
        return NGX_ERROR;
    }

    if (ngx_nonblocking(fd) == -1) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
            "kcp: ngx_nonblocking failed");
        ngx_close_socket(fd);
        return NGX_ERROR;
    }

    /* Wrap the fd in an nginx connection so the event loop drives reads. */
    c = ngx_get_connection(fd, cycle->log);
    if (c == NULL) {
        ngx_close_socket(fd);
        return NGX_ERROR;
    }

    c->log = cycle->log;
    c->log->connection = c->number;
    c->data = ctx;

    rev = c->read;
    rev->log = c->log;
    rev->data = c;
    rev->handler = ngx_rtmp_kcp_udp_read_handler;
    rev->ready = 1;

    if (ngx_add_event(rev, NGX_READ_EVENT, 0) == NGX_ERROR) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0,
            "kcp: ngx_add_event failed");
        ngx_free_connection(c);
        ngx_close_socket(fd);
        return NGX_ERROR;
    }

    ctx->udp_conn = c;
    ctx->read_ev = rev;

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
        "kcp: UDP listener bound on 0.0.0.0:%ui (fd=%d)",
        conf->listen_port, fd);

    return NGX_OK;
}


/*
 * Resolve the per-server KCP configuration for this worker. Since nginx
 * supports multiple server{} blocks inside rtmp{}, we pick the first one
 * that has kcp_listen enabled. Multiple KCP listeners is a future feature.
 */
static ngx_rtmp_kcp_main_conf_t *
ngx_rtmp_kcp_resolve_conf(ngx_cycle_t *cycle)
{
    ngx_rtmp_core_main_conf_t  *cmcf;
    ngx_rtmp_core_srv_conf_t  **cscfp;
    ngx_uint_t                  i, j, enabled;
    ngx_rtmp_kcp_main_conf_t   *kcf, *kc;

    cmcf = ngx_rtmp_core_main_conf;
    if (cmcf == NULL) {
        return NULL;
    }

    cscfp = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        if (cscfp[i]->ctx == NULL) {
            continue;
        }
        kcf = cscfp[i]->ctx->srv_conf[ngx_rtmp_kcp_module.ctx_index];
        if (kcf != NULL && kcf->enable == 1) {
            /*
             * Only a single KCP UDP listener is supported per worker. If more
             * than one server{} enables kcp_listen, we use the first and warn
             * so the operator is not surprised by the others being ignored.
             * Set all kcp_* directives in the server{} block that owns the
             * listener; per-server KCP configuration is not supported.
             */
            enabled = 0;
            for (j = 0; j < cmcf->servers.nelts; j++) {
                if (cscfp[j]->ctx == NULL) {
                    continue;
                }
                kc = cscfp[j]->ctx->srv_conf[ngx_rtmp_kcp_module.ctx_index];
                if (kc != NULL && kc->enable == 1) {
                    enabled++;
                }
            }
            if (enabled > 1) {
                ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                    "kcp: %ui server blocks enable kcp_listen; only the "
                    "first is used (single KCP listener per worker)", enabled);
            }
            return kcf;
        }
    }
    return NULL;
}


/*
 * Apply default values to any unset KCP configuration fields. Done here
 * rather than in merge_conf because we operate on a single resolved conf.
 */
static void
ngx_rtmp_kcp_finalize_conf(ngx_rtmp_kcp_main_conf_t *conf)
{
    if (conf->max_sessions == (ngx_uint_t) NGX_CONF_UNSET_UINT) {
        conf->max_sessions = 4096;
    }
    if (conf->session_timeout == (ngx_msec_t) NGX_CONF_UNSET_MSEC) {
        conf->session_timeout = 60000;
    }
    if (conf->sndbuf == (size_t) NGX_CONF_UNSET_SIZE) {
        conf->sndbuf = 4 * 1024 * 1024;
    }
    if (conf->rcvbuf == (size_t) NGX_CONF_UNSET_SIZE) {
        conf->rcvbuf = 4 * 1024 * 1024;
    }

    /* If no profile was set, default to low_latency. */
    if (conf->profile.len == 0) {
        ngx_str_set(&conf->profile, "low_latency");
        ngx_rtmp_kcp_apply_profile(conf, NGX_RTMP_KCP_PROFILE_LOW_LATENCY);
    }
}


static ngx_int_t
ngx_rtmp_kcp_init_process(ngx_cycle_t *cycle)
{
    ngx_rtmp_kcp_main_conf_t   *conf;

    /* Only worker processes (not master) need the listener. */
    if (ngx_process != NGX_PROCESS_WORKER
        && ngx_process != NGX_PROCESS_SINGLE)
    {
        return NGX_OK;
    }

    conf = ngx_rtmp_kcp_resolve_conf(cycle);
    if (conf == NULL) {
        /* KCP not enabled in any server block; nothing to do. */
        return NGX_OK;
    }
    ngx_rtmp_kcp_finalize_conf(conf);

    /*
     * Stash the resolved config; the actual UDP listener is brought up
     * lazily from ngx_rtmp_init_connection() on the first accepted
     * connection. We cannot call ngx_get_connection / ngx_add_event
     * directly from init_process because the RTMP modules precede
     * ngx_event_core_module in cycle->modules, so the connection table
     * and event backend are not initialized yet at this point.
     */
    ngx_rtmp_kcp_resolved_conf = conf;
    return NGX_OK;
}


/*
 * Bring up the KCP UDP listener. Idempotent; safe to call from
 * ngx_rtmp_init_connection() on every new connection.
 */
static ngx_int_t
ngx_rtmp_kcp_bootstrap_listener(ngx_cycle_t *cycle)
{
    ngx_rtmp_kcp_worker_ctx_t  *ctx;
    ngx_rtmp_kcp_main_conf_t   *conf;
    ngx_pool_t                 *pool;

    if (ngx_rtmp_kcp_listener_started) {
        return NGX_OK;
    }
    conf = ngx_rtmp_kcp_resolved_conf;
    if (conf == NULL) {
        return NGX_OK;
    }

    pool = ngx_create_pool(16 * 1024, cycle->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    ctx = ngx_pcalloc(pool, sizeof(ngx_rtmp_kcp_worker_ctx_t));
    if (ctx == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }
    ctx->pool = pool;
    ctx->log = cycle->log;
    ctx->conf = conf;
    ctx->next_conv = 1;

    ctx->hash_size = conf->max_sessions * 2;
    if (ctx->hash_size < 256) {
        ctx->hash_size = 256;
    }
    ctx->buckets = ngx_pcalloc(pool,
        sizeof(ngx_rtmp_kcp_session_t *) * ctx->hash_size);
    if (ctx->buckets == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    if (ngx_rtmp_kcp_open_udp(cycle, ctx, conf) != NGX_OK) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    ngx_rtmp_kcp_worker_ctx = ctx;
    ngx_rtmp_kcp_listener_started = 1;
    return NGX_OK;
}


/*
 * Public hook invoked by ngx_rtmp_init_connection() on the first TCP
 * connection accepted by the worker. Triggers lazy listener setup.
 */
void
ngx_rtmp_kcp_maybe_bootstrap(ngx_cycle_t *cycle)
{
    if (ngx_rtmp_kcp_resolved_conf != NULL && !ngx_rtmp_kcp_listener_started) {
        if (ngx_rtmp_kcp_bootstrap_listener(cycle) != NGX_OK) {
            ngx_log_error(NGX_LOG_ALERT, cycle->log, 0,
                "kcp: listener bootstrap failed");
        }
    }
}


static void
ngx_rtmp_kcp_exit_process(ngx_cycle_t *cycle)
{
    ngx_rtmp_kcp_worker_ctx_t  *ctx;
    ngx_uint_t                  i;
    ngx_rtmp_kcp_session_t     *s, *next;

    ctx = ngx_rtmp_kcp_worker_ctx;
    if (ctx == NULL) {
        return;
    }
    ngx_rtmp_kcp_worker_ctx = NULL;

    /* Tear down all sessions. `next` is saved before the pool is destroyed
     * because destroying the session pool frees the session struct itself. */
    for (i = 0; i < ctx->hash_size; i++) {
        s = ctx->buckets[i];
        while (s) {
            next = s->next;
            if (s->kcp) {
                ikcp_release(s->kcp);
                s->kcp = NULL;
            }
            if (s->pool != NULL) {
                ngx_pool_t  *spool = s->pool;
                s->pool = NULL;
                ngx_destroy_pool(spool);
            }
            s = next;
        }
        ctx->buckets[i] = NULL;
    }

    if (ctx->udp_conn) {
        if (ctx->read_ev && ctx->read_ev->active) {
            ngx_del_event(ctx->read_ev, NGX_READ_EVENT, 0);
        }
        if (ctx->udp_conn->fd != (ngx_socket_t) -1) {
            ngx_close_socket(ctx->udp_conn->fd);
            ctx->udp_conn->fd = (ngx_socket_t) -1;
        }
        ngx_free_connection(ctx->udp_conn);
        ctx->udp_conn = NULL;
    }

    ngx_destroy_pool(ctx->pool);
    (void)cycle;
}


/*
 * Public entry points (used by future external triggers; currently the
 * lifecycle is self-contained inside init/exit_process).
 */
ngx_int_t
ngx_rtmp_kcp_start_listener(ngx_cycle_t *cycle,
    ngx_rtmp_kcp_main_conf_t *conf)
{
    (void)cycle;
    (void)conf;
    return NGX_OK;
}


void
ngx_rtmp_kcp_stop_listener(ngx_cycle_t *cycle)
{
    (void)cycle;
}


/* Accessor for the handshake and transport_kcp modules. */
ngx_rtmp_kcp_worker_ctx_t *
ngx_rtmp_kcp_get_worker_ctx(void)
{
    return ngx_rtmp_kcp_worker_ctx;
}
