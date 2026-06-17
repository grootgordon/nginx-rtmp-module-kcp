
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 ngx-kcp contributors
 *
 * ngx_rtmp_kcp_handshake.c - Server-side KRTM handshake (HELLO/WELCOME).
 *
 * Implements the plain-UDP handshake protocol that runs BEFORE the KCP layer
 * is established. See DESIGN.md section 7 and third_party/kcp_rtmp_proto.h
 * for the wire format. This file is shared byte-for-byte with the FFmpeg
 * client; any field layout change here MUST be mirrored in the client.
 *
 * Flow:
 *   1. Client sends HELLO (~52 bytes without token, ~84 bytes with).
 *   2. Server validates magic/version, optional HMAC token, rate limit.
 *   3. Server allocates a 32-bit conv and creates the ikcpcb.
 *   4. Server sends WELCOME (40 bytes) with status=0 and final params.
 *   5. Both sides switch to KCP-wrapped data exchange.
 *
 * The handler is idempotent: if a HELLO is retransmitted from the same peer
 * address while a session exists, the existing WELCOME is resent verbatim
 * (no new session, no new conv).
 *
 * Status codes:
 *   0 OK, 1 bad_token, 2 version_mismatch, 3 server_full, 4 bad_params
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "ngx_rtmp.h"
#include "ngx_rtmp_kcp_module.h"
#include "kcp_rtmp_proto.h"

#include <openssl/hmac.h>
#include <openssl/sha.h>


/* Defined in ngx_rtmp_kcp_module.c; not in any public header. */
extern ngx_rtmp_kcp_worker_ctx_t *ngx_rtmp_kcp_get_worker_ctx(void);

/* Defined at the bottom of this file. */
uint64_t ngx_rtmp_r64_be_to_host(uint64_t v);


/*
 * Compute HMAC-SHA256(secret, client_nonce || timestamp_ms) into out[32].
 * The key is the configured kcp_secret; if empty this is never called.
 *
 * Wire layout for the data (matches DESIGN.md 7.5):
 *   client_nonce   as 4 bytes big-endian
 *   timestamp_ms   as 8 bytes big-endian
 *
 * The data buffer is 12 bytes total.
 */
void
ngx_rtmp_kcp_compute_hmac(const ngx_str_t *secret, uint32_t client_nonce,
    uint64_t timestamp_ms, u_char out[32])
{
    u_char    data[12];
    u_char   *p;
    unsigned  outlen;

    /* Big-endian encoding of client_nonce (4 bytes). */
    p = data;
    *p++ = (u_char)(client_nonce >> 24);
    *p++ = (u_char)(client_nonce >> 16);
    *p++ = (u_char)(client_nonce >> 8);
    *p++ = (u_char)(client_nonce);

    /* Big-endian encoding of timestamp_ms (8 bytes). */
    *p++ = (u_char)(timestamp_ms >> 56);
    *p++ = (u_char)(timestamp_ms >> 48);
    *p++ = (u_char)(timestamp_ms >> 40);
    *p++ = (u_char)(timestamp_ms >> 32);
    *p++ = (u_char)(timestamp_ms >> 24);
    *p++ = (u_char)(timestamp_ms >> 16);
    *p++ = (u_char)(timestamp_ms >> 8);
    *p++ = (u_char)(timestamp_ms);

    outlen = 32;
    HMAC(EVP_sha256(),
         secret->data, (int) secret->len,
         data, sizeof(data),
         out, &outlen);
}


/*
 * Send a WELCOME packet to `addr`. Used both for the OK case (status=0,
 * assigned_conv set) and for error cases (status!=0, assigned_conv=0).
 *
 * Note: byte order on the wire is big-endian for all multi-byte fields,
 * per DESIGN.md and the shared proto header.
 */
static void
ngx_rtmp_kcp_send_welcome(ngx_rtmp_kcp_worker_ctx_t *ctx,
    const struct sockaddr *addr, socklen_t addrlen,
    uint16_t status, uint32_t assigned_conv,
    const ngx_rtmp_kcp_params_t *params)
{
    krtmp_welcome_t   welcome;
    ssize_t           sent;

    ngx_memzero(&welcome, sizeof(welcome));

    welcome.magic[0] = KRTMP_MAGIC0;
    welcome.magic[1] = KRTMP_MAGIC1;
    welcome.magic[2] = KRTMP_MAGIC2;
    welcome.magic[3] = KRTMP_MAGIC3;
    welcome.version  = htons(KRTMP_PROTO_VER);
    welcome.status   = htons(status);

    /* assigned_conv: kept in host order on this struct, but written to the
     * wire in network (big-endian) order. We use htonl for explicitness. */
    welcome.assigned_conv = htonl(assigned_conv);

    /* KCP parameters in big-endian. */
    welcome.kcp_nodelay  = htonl((uint32_t) params->nodelay);
    welcome.kcp_interval = htonl((uint32_t) params->interval);
    welcome.kcp_resend   = htonl((uint32_t) params->resend);
    welcome.kcp_nc       = htonl((uint32_t) params->nc);
    welcome.kcp_sndwnd   = htonl((uint32_t) params->sndwnd);
    welcome.kcp_rcvwnd   = htonl((uint32_t) params->rcvwnd);
    welcome.kcp_mtu      = htonl((uint32_t) params->mtu);

    sent = sendto(ctx->udp_conn->fd, &welcome, sizeof(welcome), 0,
                  addr, addrlen);
    if (sent < 0) {
        ngx_log_error(NGX_LOG_ERR, ctx->log, ngx_errno,
            "kcp: sendto WELCOME failed (status=%d)", status);
    } else {
        ctx->total_bytes_sent += (uint64_t) sent;
        ngx_log_debug3(NGX_LOG_DEBUG_RTMP, ctx->log, 0,
            "kcp: sent WELCOME status=%d conv=0x%08uxD bytes=%z",
            status, assigned_conv, sent);
    }
}


/*
 * KCP uses its default malloc/free allocator. We considered routing it
 * through the nginx pool via ikcp_allocator(), but KCP frees individual
 * nodes eagerly (not pooled), and nginx pools don't support per-allocation
 * free, so we leave the libc allocator in place. Memory is bounded by
 * KCP's window sizes.
 */


/*
 * Output hook invoked by ikcp when it wants to emit a UDP datagram. We
 * send it via the shared UDP socket to the session's recorded peer address.
 */
static int
ngx_rtmp_kcp_ikcp_output(const char *buf, int len, ikcpcb *kcp, void *user)
{
    ngx_rtmp_kcp_session_t  *s = (ngx_rtmp_kcp_session_t *) user;
    ngx_rtmp_kcp_worker_ctx_t *ctx;
    ssize_t                  sent;

    ctx = ngx_rtmp_kcp_get_worker_ctx();
    if (ctx == NULL || ctx->udp_conn == NULL) {
        return -1;
    }

    sent = sendto(ctx->udp_conn->fd, buf, (size_t) len, 0,
                  (struct sockaddr *) &s->peer_addr, s->peer_len);
    if (sent < 0) {
        ngx_log_debug1(NGX_LOG_DEBUG_RTMP, ctx->log, ngx_errno,
            "kcp: ikcp_output sendto failed", 0);
        return -1;
    }
    ctx->total_bytes_sent += (uint64_t) sent;
    ngx_log_debug3(NGX_LOG_DEBUG_RTMP, ctx->log, 0,
        "kcp_output: conv=0x%08uxD sent=%z waitsnd=%d",
        s->conv, sent, ikcp_waitsnd(s->kcp));
    return 0;
}


/*
 * Create and initialize a new KCP session for the given conv. The ikcpcb is
 * configured with the negotiated parameters and the output hook that routes
 * emitted packets to the shared UDP socket.
 */
static ngx_rtmp_kcp_session_t *
ngx_rtmp_kcp_create_session(ngx_rtmp_kcp_worker_ctx_t *ctx,
    uint32_t conv, const struct sockaddr *addr, socklen_t addrlen,
    const ngx_rtmp_kcp_params_t *params)
{
    ngx_pool_t                *spool;
    ngx_rtmp_kcp_session_t    *s;
    ikcpcb                    *kcp;

    /* Dedicated pool per session so teardown is clean. */
    spool = ngx_create_pool(8 * 1024, ctx->log);
    if (spool == NULL) {
        return NULL;
    }

    s = ngx_pcalloc(spool, sizeof(ngx_rtmp_kcp_session_t));
    if (s == NULL) {
        ngx_destroy_pool(spool);
        return NULL;
    }

    /* The session struct itself lives in spool, so we must remember spool
     * on the session and destroy it in ngx_rtmp_kcp_session_free(). ikcp
     * uses the libc allocator (not this pool) for its own buffers, freed
     * by ikcp_release(); recv_buf below comes from the worker pool. */
    s->pool = spool;

    kcp = ikcp_create(conv, s);
    if (kcp == NULL) {
        return NULL;
    }

    /* Configure KCP per the negotiated parameters. */
    ikcp_nodelay(kcp, (int) params->nodelay, (int) params->interval,
                 (int) params->resend, (int) params->nc);
    ikcp_wndsize(kcp, (int) params->sndwnd, (int) params->rcvwnd);
    ikcp_setmtu(kcp, (int) params->mtu);

    /* Wire the output hook and a per-session allocator. */
    ikcp_setoutput(kcp, ngx_rtmp_kcp_ikcp_output);
    /* Note: ikcp_setuser is not in the public KCP API; we pass the session
     * through ikcp_create's user argument (used by output hook). */

    s->conv = conv;
    ngx_memcpy(&s->peer_addr, addr, addrlen);
    s->peer_len = addrlen;
    s->kcp = kcp;
    s->params = *params;
    s->handshake_done = 1;
    s->last_input_ms = ngx_current_msec;

    /* Allocate the receive ring buffer. Sized generously (256 KB) so bursty
     * video (keyframes) and pipelined handshake + chunk traffic do not
     * overflow between update ticks; the drain loop uses ikcp_peeksize() to
     * leave oversized messages in KCP rather than truncating them, so this
     * only needs to cover the largest single burst the RTMP layer leaves
     * unconsumed. Allocated from the worker pool; reclaimed at worker exit. */
    s->recv_buf_size = 256 * 1024;
    s->recv_buf = ngx_pcalloc(ctx->pool, s->recv_buf_size);
    if (s->recv_buf == NULL) {
        ikcp_release(kcp);
        return NULL;
    }
    s->recv_start = 0;
    s->recv_end = 0;

    return s;
}


/*
 * HELLO handler. Called from the UDP read dispatcher for every datagram
 * starting with "KRTM". Decodes the HELLO, validates fields, allocates a
 * session, and emits WELCOME.
 *
 * Idempotency: if a session already exists for the source address, we
 * re-emit the original WELCOME and return without allocating a new conv.
 */
ngx_int_t
ngx_rtmp_kcp_handle_hello(ngx_rtmp_kcp_worker_ctx_t *ctx,
    u_char *buf, ssize_t len, struct sockaddr *addr, socklen_t addrlen)
{
    krtmp_hello_t              hello;
    uint32_t                   conv;
    ngx_rtmp_kcp_session_t    *s;
    ngx_rtmp_kcp_params_t      negotiated;
    u_char                     expected_token[32];
    ngx_rtmp_kcp_main_conf_t  *conf = ctx->conf;

    /* Minimum HELLO size (no token). */
    if ((size_t) len < KRTMP_HELLO_SIZE_MIN) {
        ngx_log_debug1(NGX_LOG_DEBUG_RTMP, ctx->log, 0,
            "kcp: HELLO too short=%z", len);
        ctx->handshake_failed++;
        return NGX_DECLINED;
    }

    /* Copy into a properly-aligned local; HELLO may be unaligned on wire. */
    ngx_memzero(&hello, sizeof(hello));
    ngx_memcpy(&hello, buf, ngx_min((size_t) len, sizeof(hello)));

    /* Validate magic. */
    if (!krtmp_is_magic(hello.magic)) {
        ctx->handshake_failed++;
        return NGX_DECLINED;
    }

    /* version is in network byte order on the wire. */
    if (ntohs(hello.version) != KRTMP_PROTO_VER) {
        ngx_log_error(NGX_LOG_INFO, ctx->log, 0,
            "kcp: HELLO version mismatch (got=%d want=%d)",
            ntohs(hello.version), KRTMP_PROTO_VER);
        ctx->handshake_failed++;
        ngx_rtmp_kcp_send_welcome(ctx, addr, addrlen,
            KRTMP_STATUS_VERSION_MISMATCH, 0, &conf->params);
        return NGX_OK;
    }

    /* Idempotency: re-send WELCOME for an existing peer. */
    s = ngx_rtmp_kcp_find_session_by_addr(ctx, addr, addrlen);
    if (s != NULL) {
        ngx_log_debug1(NGX_LOG_DEBUG_RTMP, ctx->log, 0,
            "kcp: HELLO retransmit for conv=0x%08uxD, resending WELCOME",
            s->conv);
        ngx_rtmp_kcp_send_welcome(ctx, addr, addrlen,
            KRTMP_STATUS_OK, s->conv, &s->params);
        return NGX_OK;
    }

    /* Verify HMAC token if present. */
    if (ntohs(hello.flags) & KRTMP_FLAG_TOKEN) {
        if (conf->secret.len == 0) {
            /* A client that offers a token is attempting authenticated
             * access; a server with no kcp_secret configured is not set up
             * to honor it. Fail closed (reject) rather than silently
             * accepting, which would let auth-attempts bypass scrutiny.
             * Open (unauthenticated) servers simply don't set a token, and
             * that path is unaffected. */
            ngx_log_error(NGX_LOG_INFO, ctx->log, 0,
                "kcp: HELLO carries a token but no kcp_secret is configured; "
                "rejecting (configure kcp_secret to accept tokens)");
            ctx->handshake_failed++;
            ngx_rtmp_kcp_send_welcome(ctx, addr, addrlen,
                KRTMP_STATUS_BAD_TOKEN, 0, &conf->params);
            return NGX_OK;
        } else {
            if ((size_t) len < KRTMP_HELLO_SIZE_FULL) {
                ngx_log_error(NGX_LOG_INFO, ctx->log, 0,
                    "kcp: HELLO with token flag but truncated");
                ctx->handshake_failed++;
                ngx_rtmp_kcp_send_welcome(ctx, addr, addrlen,
                    KRTMP_STATUS_BAD_TOKEN, 0, &conf->params);
                return NGX_OK;
            }
            ngx_rtmp_kcp_compute_hmac(&conf->secret,
                ntohl(hello.client_nonce),
                ngx_rtmp_r64_be_to_host(hello.timestamp_ms),
                expected_token);
            if (ngx_memcmp(hello.token, expected_token, 32) != 0) {
                ngx_log_error(NGX_LOG_INFO, ctx->log, 0,
                    "kcp: HELLO token mismatch");
                ctx->handshake_failed++;
                ngx_rtmp_kcp_send_welcome(ctx, addr, addrlen,
                    KRTMP_STATUS_BAD_TOKEN, 0, &conf->params);
                return NGX_OK;
            }
        }
    }

    /* Rate limit. */
    if (ctx->active_sessions >= conf->max_sessions) {
        ngx_log_error(NGX_LOG_WARN, ctx->log, 0,
            "kcp: server full (active=%ui max=%ui)",
            ctx->active_sessions, conf->max_sessions);
        ctx->handshake_failed++;
        ngx_rtmp_kcp_send_welcome(ctx, addr, addrlen,
            KRTMP_STATUS_SERVER_FULL, 0, &conf->params);
        return NGX_OK;
    }

    /* Negotiate parameters. Server's configured profile wins; we ignore the
     * client's proposed parameters per DESIGN.md 7.3 (server may adjust). */
    negotiated = conf->params;

    /* Allocate conv. If client proposed one, we still allocate fresh. */
    conv = ngx_rtmp_kcp_allocate_conv(ctx);

    s = ngx_rtmp_kcp_create_session(ctx, conv, addr, addrlen, &negotiated);
    if (s == NULL) {
        ngx_log_error(NGX_LOG_ERR, ctx->log, 0,
            "kcp: session creation failed");
        ctx->handshake_failed++;
        return NGX_ERROR;
    }

    if (ngx_rtmp_kcp_session_insert(ctx, s) != NGX_OK) {
        ikcp_release(s->kcp);
        ctx->handshake_failed++;
        return NGX_ERROR;
    }

    ctx->handshake_ok++;
    ctx->total_sessions++;

    ngx_log_error(NGX_LOG_INFO, ctx->log, 0,
        "kcp: HELLO accepted conv=0x%08uxD from peer (active=%ui)",
        conv, ctx->active_sessions);

    /* Send WELCOME. */
    ngx_rtmp_kcp_send_welcome(ctx, addr, addrlen,
        KRTMP_STATUS_OK, conv, &negotiated);

    /*
     * Inject into the nginx-rtmp pipeline (S4). Defined in
     * ngx_rtmp_transport_kcp.c. This fabricates a fake ngx_connection_t bound
     * to a real fd with permanently-ready events, then drives the existing
     * ngx_rtmp_init_session() / ngx_rtmp_handshake() flow with the KCP
     * transport ops installed. The fd is never registered with the event
     * backend; wakeups come from the per-session update timer via
     * ngx_post_event(). See ngx_rtmp_transport_kcp.c for the full rationale.
     *
     * A failure here is logged but not propagated: the session stays alive so
     * retransmitted HELLOs from the same peer still receive an idempotent
     * WELCOME, and the RTMP side finalizes itself cleanly on its own timeout.
     */
    {
        extern ngx_int_t ngx_rtmp_kcp_inject_into_rtmp(
            ngx_rtmp_kcp_worker_ctx_t *ctx, ngx_rtmp_kcp_session_t *s);

        if (ngx_rtmp_kcp_inject_into_rtmp(ctx, s) != NGX_OK) {
            ngx_log_error(NGX_LOG_ERR, ctx->log, 0,
                "kcp: RTMP injection failed for conv=0x%08uxD", conv);
        }
    }

    return NGX_OK;
}


/*
 * Helper: convert a 64-bit big-endian field to host order. nginx doesn't
 * provide this directly so we synthesize it via ntohl.
 */
uint64_t
ngx_rtmp_r64_be_to_host(uint64_t v)
{
    return ((uint64_t) ntohl((uint32_t) v) << 32) |
           ((uint64_t) ntohl((uint32_t)(v >> 32)));
}
