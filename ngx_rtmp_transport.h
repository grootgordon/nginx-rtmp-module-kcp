
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 ngx-kcp contributors
 *
 * ngx_rtmp_transport.h - Transport abstraction for RTMP connections.
 *
 * Lets the RTMP protocol layer (handshake / chunk / AMF) read/write via a
 * pluggable ops table so that the underlying transport can be either the
 * regular nginx TCP socket (passthrough) or a KCP-over-UDP session.
 *
 * Backward compatibility: when the transport pointer is NULL, callers MUST
 * fall back to the legacy direct c->recv/c->send behavior. This keeps the
 * unmodified TCP path byte-for-byte identical to upstream for sessions that
 * do not opt in to KCP.
 */


#ifndef _NGX_RTMP_TRANSPORT_H_INCLUDED_
#define _NGX_RTMP_TRANSPORT_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_rtmp.h"


typedef struct ngx_rtmp_transport_s  ngx_rtmp_transport_t;

typedef struct {
    /*
     * Read up to `size` bytes into `buf`. Non-blocking.
     * Returns:
     *   >0           number of bytes read
     *   0            peer closed
     *   NGX_AGAIN    would block (caller should register read event)
     *   NGX_ERROR    hard error
     */
    ssize_t (*recv)(ngx_rtmp_session_t *s, u_char *buf, size_t size);

    /*
     * Write up to `len` bytes from `buf`. Non-blocking.
     * Returns:
     *   >0           number of bytes written
     *   0            peer closed (treat like NGX_AGAIN in nginx style)
     *   NGX_AGAIN    would block
     *   NGX_ERROR    hard error
     */
    ssize_t (*send)(ngx_rtmp_session_t *s, u_char *buf, size_t len);

    /*
     * Close the transport. Idempotent; called from ngx_rtmp_finalize_session.
     * For TCP this is a no-op (nginx owns the connection lifecycle). For KCP
     * this tears down the ikcpcb and releases session resources.
     */
    void    (*close)(ngx_rtmp_session_t *s);

    /*
     * Return the file descriptor used for event-loop integration, or
     * NGX_ERROR if none. TCP returns c->fd; KCP returns the shared UDP fd.
     */
    ngx_int_t (*get_fd)(ngx_rtmp_session_t *s);
} ngx_rtmp_transport_ops_t;


struct ngx_rtmp_transport_s {
    const ngx_rtmp_transport_ops_t *ops;
    void                           *priv;   /* transport-specific data */
};


extern const ngx_rtmp_transport_ops_t  ngx_rtmp_transport_tcp_ops;
extern const ngx_rtmp_transport_ops_t  ngx_rtmp_transport_kcp_ops;


/*
 * Convenience wrappers that route through the transport when present and
 * fall back to legacy direct socket I/O otherwise. Use these everywhere
 * instead of c->recv / c->send so the KCP path is transparent to callers.
 */
static ngx_inline ssize_t
ngx_rtmp_transport_recv(ngx_rtmp_session_t *s, u_char *buf, size_t size)
{
    if (s->transport && s->transport->ops && s->transport->ops->recv) {
        return s->transport->ops->recv(s, buf, size);
    }
    return s->connection->recv(s->connection, buf, size);
}


static ngx_inline ssize_t
ngx_rtmp_transport_send(ngx_rtmp_session_t *s, u_char *buf, size_t len)
{
    if (s->transport && s->transport->ops && s->transport->ops->send) {
        return s->transport->ops->send(s, buf, len);
    }
    return s->connection->send(s->connection, buf, len);
}


static ngx_inline void
ngx_rtmp_transport_close(ngx_rtmp_session_t *s)
{
    if (s->transport && s->transport->ops && s->transport->ops->close) {
        s->transport->ops->close(s);
    }
}


#endif /* _NGX_RTMP_TRANSPORT_H_INCLUDED_ */
