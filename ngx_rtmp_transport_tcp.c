
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 ngx-kcp contributors
 *
 * ngx_rtmp_transport_tcp.c - TCP transport for RTMP.
 *
 * Pure passthrough to nginx's built-in ngx_event recv/send on the session's
 * underlying ngx_connection_t. Behavior MUST be byte-for-byte identical to
 * the legacy direct c->recv / c->send calls, so the TCP path serves as a
 * regression-safe baseline. Sessions without a transport pointer also fall
 * back to direct socket I/O (see ngx_rtmp_transport_recv/send inlines).
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_rtmp.h"
#include "ngx_rtmp_transport.h"


static ssize_t
ngx_rtmp_transport_tcp_recv(ngx_rtmp_session_t *s, u_char *buf, size_t size)
{
    return s->connection->recv(s->connection, buf, size);
}


static ssize_t
ngx_rtmp_transport_tcp_send(ngx_rtmp_session_t *s, u_char *buf, size_t len)
{
    return s->connection->send(s->connection, buf, len);
}


static void
ngx_rtmp_transport_tcp_close(ngx_rtmp_session_t *s)
{
    /* nginx owns the TCP connection lifecycle; nothing to do here. */
    (void)s;
}


static ngx_int_t
ngx_rtmp_transport_tcp_get_fd(ngx_rtmp_session_t *s)
{
    return s->connection->fd;
}


const ngx_rtmp_transport_ops_t  ngx_rtmp_transport_tcp_ops = {
    .recv   = ngx_rtmp_transport_tcp_recv,
    .send   = ngx_rtmp_transport_tcp_send,
    .close  = ngx_rtmp_transport_tcp_close,
    .get_fd = ngx_rtmp_transport_tcp_get_fd,
};
