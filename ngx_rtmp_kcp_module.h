
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 ngx-kcp contributors
 *
 * ngx_rtmp_kcp_module.h - KCP-over-UDP transport for nginx-rtmp.
 *
 * This module adds an opt-in UDP listener that accepts KCP-wrapped RTMP
 * streams alongside the legacy TCP listener. See DESIGN.md for the full
 * architecture. The module is a core module (not a regular RTMP module)
 * because it manages its own UDP socket lifecycle rather than hooking
 * into the existing RTMP connection pipeline.
 *
 * Key design points:
 *   - One UDP socket per worker serves all KCP sessions (nginx UDP model).
 *   - Each KCP session is identified by a 32-bit conv and routed to the
 *     matching ikcpcb by parsing the KCP header of every inbound datagram.
 *   - Handshake (HELLO/WELCOME) is plain UDP; ikcpcb is created only after
 *     WELCOME is sent with status=0.
 *   - Each session owns an ngx_event_t timer that drives ikcp_update and
 *     drains ikcp_recv into a per-session ring buffer consumed by the RTMP
 *     protocol layer via the KCP transport ops.
 *   - When KCP is not configured (no kcp_listen directive), this module is
 *     inert and the legacy TCP path is unchanged.
 */


#ifndef _NGX_RTMP_KCP_MODULE_H_INCLUDED_
#define _NGX_RTMP_KCP_MODULE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_rtmp.h"
#include "ngx_rtmp_transport.h"

#include <ikcp.h>


/*
 * KCP profile presets (see DESIGN.md section 8.2).
 */
typedef enum {
    NGX_RTMP_KCP_PROFILE_LOW_LATENCY = 0,
    NGX_RTMP_KCP_PROFILE_BALANCE     = 1,
    NGX_RTMP_KCP_PROFILE_THROUGHPUT  = 2
} ngx_rtmp_kcp_profile_t;


/*
 * Resolved KCP parameters (either from a profile preset or overridden by
 * HELLO negotiation). These are applied to every ikcpcb created for this
 * server block.
 */
typedef struct {
    ngx_uint_t       nodelay;
    ngx_uint_t       interval;       /* ms */
    ngx_uint_t       resend;
    ngx_uint_t       nc;
    ngx_uint_t       sndwnd;
    ngx_uint_t       rcvwnd;
    ngx_uint_t       mtu;
} ngx_rtmp_kcp_params_t;


/*
 * Per-server-block configuration. Populated from kcp_* directives. Lives in
 * ngx_rtmp_core_srv_conf_t via the new kcp_* offset fields.
 */
typedef struct {
    ngx_flag_t              enable;             /* 1 if kcp_listen set */
    ngx_uint_t              listen_port;        /* 9000 */
    ngx_str_t               profile;            /* low_latency|balance|throughput */
    ngx_str_t               secret;             /* HMAC key */
    ngx_uint_t              max_sessions;       /* 4096 */
    ngx_msec_t              session_timeout;    /* 60s */
    size_t                  sndbuf;             /* SO_SNDBUF */
    size_t                  rcvbuf;             /* SO_RCVBUF */

    ngx_rtmp_kcp_params_t   params;             /* resolved KCP params */
} ngx_rtmp_kcp_main_conf_t;


/*
 * Per-KCP-session structure. One per accepted KCP client.
 */
typedef struct ngx_rtmp_kcp_session_s {
    uint32_t                     conv;
    struct sockaddr_storage      peer_addr;       /* key for HELLO idempotency */
    socklen_t                    peer_len;

    ngx_pool_t                  *pool;            /* owns this session struct */
    ikcpcb                      *kcp;
    ngx_event_t                  update_ev;       /* drives ikcp_update + idle timeout */

    ngx_rtmp_session_t          *rtmp_session;    /* back-pointer once injected */

    /* Receive ring buffer: bytes drained from ikcp_recv, awaiting RTMP read. */
    u_char                      *recv_buf;
    size_t                       recv_buf_size;
    size_t                       recv_start;
    size_t                       recv_end;

    /* Indicates that the session's KCP data was just produced; lets the
     * transport recv op signal the RTMP layer to retry reads. */
    ngx_msec_t                   last_input_ms;

    /* Resolved parameters actually applied to this session's ikcpcb. */
    ngx_rtmp_kcp_params_t        params;

    unsigned                     handshake_done:1;
    unsigned                     closed:1;
    unsigned                     in_rtmp_cycle:1;  /* already injected */

    /* Linkage in the worker's session list. */
    struct ngx_rtmp_kcp_session_s *next;
} ngx_rtmp_kcp_session_t;


/*
 * Per-worker runtime context. Created in init_process, holds the UDP socket
 * connection and the session pool keyed by conv.
 */
typedef struct {
    ngx_connection_t          *udp_conn;       /* nginx connection wrapping UDP fd */
    ngx_event_t               *read_ev;        /* fired when UDP socket readable */
    ngx_pool_t                *pool;
    ngx_log_t                 *log;

    ngx_rtmp_kcp_main_conf_t  *conf;           /* resolved server config */

    /* session hash table (simple chained, sized to max_sessions). */
    ngx_uint_t                 hash_size;
    ngx_rtmp_kcp_session_t   **buckets;

    ngx_uint_t                 active_sessions;
    ngx_uint_t                 total_sessions;
    ngx_uint_t                 handshake_ok;
    ngx_uint_t                 handshake_failed;
    uint64_t                   total_bytes_recv;
    uint64_t                   total_bytes_sent;

    uint32_t                   next_conv;       /* monotonic conv allocator */
} ngx_rtmp_kcp_worker_ctx_t;


/* Public entry points used by ngx_rtmp_core_module to start/stop the listener. */
ngx_int_t ngx_rtmp_kcp_start_listener(ngx_cycle_t *cycle,
    ngx_rtmp_kcp_main_conf_t *conf);
void ngx_rtmp_kcp_stop_listener(ngx_cycle_t *cycle);

/* Lazy listener bootstrap; called from ngx_rtmp_init_connection() on the
 * first accepted connection so the UDP listener is brought up after the
 * nginx event loop is ready. */
void ngx_rtmp_kcp_maybe_bootstrap(ngx_cycle_t *cycle);

/* Accessor for the handshake and transport_kcp modules. */
ngx_rtmp_kcp_worker_ctx_t *ngx_rtmp_kcp_get_worker_ctx(void);


/* Helpers exposed to ngx_rtmp_kcp_handshake.c. */
ngx_rtmp_kcp_session_t *ngx_rtmp_kcp_find_session(
    ngx_rtmp_kcp_worker_ctx_t *ctx, uint32_t conv);
ngx_rtmp_kcp_session_t *ngx_rtmp_kcp_find_session_by_addr(
    ngx_rtmp_kcp_worker_ctx_t *ctx,
    const struct sockaddr *addr, socklen_t addrlen);
uint32_t ngx_rtmp_kcp_allocate_conv(ngx_rtmp_kcp_worker_ctx_t *ctx);
ngx_int_t ngx_rtmp_kcp_session_insert(ngx_rtmp_kcp_worker_ctx_t *ctx,
    ngx_rtmp_kcp_session_t *s);
void ngx_rtmp_kcp_session_remove(ngx_rtmp_kcp_worker_ctx_t *ctx,
    ngx_rtmp_kcp_session_t *s);
void ngx_rtmp_kcp_session_free(ngx_rtmp_kcp_worker_ctx_t *ctx,
    ngx_rtmp_kcp_session_t *s);


/* Extern declared so transport_kcp.c can reach the worker context when needed. */
extern ngx_module_t  ngx_rtmp_kcp_module;


#endif /* _NGX_RTMP_KCP_MODULE_H_INCLUDED_ */
