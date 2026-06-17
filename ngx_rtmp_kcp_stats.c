
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 ngx-kcp contributors
 *
 * ngx_rtmp_kcp_stats.c - Stub for KCP metrics export.
 *
 * The full stub_status-style HTTP endpoint is S5 work. For now this file
 * exists so the build references it; it provides a single accessor used
 * by future log lines and (eventually) a /kcp_status location.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_rtmp.h"
#include "ngx_rtmp_kcp_module.h"


extern ngx_rtmp_kcp_worker_ctx_t *ngx_rtmp_kcp_get_worker_ctx(void);


/*
 * Format current KCP counters into the provided buffer in a
 * stub_status-compatible key: value format. Returns NGX_OK on success.
 *
 * This is a placeholder; a full implementation would register an HTTP
 * location handler (likely via ngx_rtmp_control_module or a dedicated
 * ngx_http_kcp_status_module).
 */
ngx_int_t
ngx_rtmp_kcp_stats_snapshot(u_char *buf, size_t len, size_t *used)
{
    ngx_rtmp_kcp_worker_ctx_t  *ctx;
    size_t                      n;

    ctx = ngx_rtmp_kcp_get_worker_ctx();
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    n = ngx_snprintf(buf, len,
        "kcp_active_sessions: %ui\n"
        "kcp_total_sessions: %ui\n"
        "kcp_handshake_ok: %ui\n"
        "kcp_handshake_failed: %ui\n"
        "kcp_total_bytes_recv: %uL\n"
        "kcp_total_bytes_sent: %uL\n",
        ctx->active_sessions,
        ctx->total_sessions,
        ctx->handshake_ok,
        ctx->handshake_failed,
        ctx->total_bytes_recv,
        ctx->total_bytes_sent) - buf;

    *used = n;
    return NGX_OK;
}
