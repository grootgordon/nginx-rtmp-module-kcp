/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 ngx-kcp / ffmpeg-kcp contributors
 *
 * kcp_rtmp_proto.h - Shared KCP/RTMP handshake protocol definitions.
 *
 * This header is shared byte-for-byte between the two ends of the KCP/RTMP
 * transport:
 *   - FFmpeg fork (ffmpeg-kcp):   client role (sends HELLO, parses WELCOME)
 *   - nginx-rtmp fork (ngx-kcp):  server role (parses HELLO, sends WELCOME)
 *
 * There is exactly ONE authoritative copy of this file; it lives in BOTH
 * trees at third_party/kcp_rtmp_proto.h and MUST be kept identical. A
 * divergence in the wire layout breaks the handshake silently, so any change
 * here must be applied to both copies in the same commit.
 *
 * Protocol overview (see DESIGN.md section 7 in both projects):
 *
 *   Client                                   Server
 *     | --- HELLO  (UDP, 52 or 84 bytes) -----> |
 *     | <-- WELCOME (UDP, 40 bytes) ------------ |
 *     | <======== KCP data (RTMP bytes) ========> |
 *
 * HELLO/WELCOME are plain UDP (NOT wrapped in KCP). The server creates its
 * ikcpcb only after sending WELCOME with status=0; from then on every
 * datagram is KCP-formatted and carries raw RTMP bytes.
 *
 * All multi-byte integer fields are **network byte order (big-endian)** on
 * the wire. Senders must htonl()/htonll() before storing into the packed
 * structs; receivers must ntohl()/ntohll() after reading. memcpying host-
 * order values onto the struct would corrupt every integer field.
 *
 * Wire layout
 * -----------
 *   krtmp_hello_t (84 bytes total):
 *     off  sz  field
 *      0   4  magic ("KRTM")
 *      4   2  version
 *      6   2  flags
 *      8   4  client_nonce
 *     12   8  timestamp_ms
 *     20   4  proposed_conv
 *     24   4  kcp_nodelay
 *     28   4  kcp_interval (ms)
 *     32   4  kcp_resend
 *     36   4  kcp_nc
 *     40   4  kcp_sndwnd
 *     44   4  kcp_rcvwnd
 *     48   4  kcp_mtu
 *     52  32  token[32]   (present only when flags & KRTMP_FLAG_TOKEN)
 *
 *   krtmp_welcome_t (40 bytes total):
 *     off  sz  field
 *      0   4  magic
 *      4   2  version
 *      6   2  status
 *      8   4  assigned_conv
 *     12   4  kcp_nodelay
 *     16   4  kcp_interval
 *     20   4  kcp_resend
 *     24   4  kcp_nc
 *     28   4  kcp_sndwnd
 *     32   4  kcp_rcvwnd
 *     36   4  kcp_mtu
 *
 * Version: v1.0 (2026-06-13)
 */

#ifndef KCP_RTMP_PROTO_H
#define KCP_RTMP_PROTO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Magic value identifying KRTM handshake packets ("KRTM"). */
#define KRTMP_MAGIC0            'K'
#define KRTMP_MAGIC1            'R'
#define KRTMP_MAGIC2            'T'
#define KRTMP_MAGIC3            'M'

/* Current protocol version. Bump on incompatible wire changes. */
#define KRTMP_PROTO_VER         1

/* HELLO flags bitmask (flags field, 16-bit big-endian on the wire). */
#define KRTMP_FLAG_TOKEN        0x0001  /* bit0: HMAC token present */

/* WELCOME status codes. */
enum {
    KRTMP_STATUS_OK               = 0,
    KRTMP_STATUS_BAD_TOKEN        = 1,
    KRTMP_STATUS_VERSION_MISMATCH = 2,
    KRTMP_STATUS_SERVER_FULL      = 3,
    KRTMP_STATUS_BAD_PARAMS       = 4
};

/*
 * HELLO packet (client -> server). token[32] is only meaningful when
 * flags & KRTMP_FLAG_TOKEN; the HELLO may be sent without it (52 bytes).
 */
#pragma pack(push, 1)
typedef struct {
    char     magic[4];        /* "KRTM" */
    uint16_t version;         /* protocol version (big-endian) */
    uint16_t flags;           /* bit0: token_present */
    uint32_t client_nonce;    /* client random (big-endian) */
    uint64_t timestamp_ms;    /* client clock in ms (big-endian) */
    uint32_t proposed_conv;   /* 0 = server allocates, else requested conv */
    uint32_t kcp_nodelay;     /* client-proposed KCP parameters (big-endian) */
    uint32_t kcp_interval;    /* ms */
    uint32_t kcp_resend;
    uint32_t kcp_nc;
    uint32_t kcp_sndwnd;
    uint32_t kcp_rcvwnd;
    uint32_t kcp_mtu;
    uint8_t  token[32];       /* HMAC-SHA256(secret, client_nonce||ts) */
} krtmp_hello_t;
#pragma pack(pop)

/*
 * WELCOME packet (server -> client). Carries the server-assigned conv and
 * the final negotiated KCP parameters (server is authoritative).
 */
#pragma pack(push, 1)
typedef struct {
    char     magic[4];        /* "KRTM" */
    uint16_t version;         /* echoed back */
    uint16_t status;          /* KRTMP_STATUS_* */
    uint32_t assigned_conv;   /* server-assigned conv (0 on error) */
    uint32_t kcp_nodelay;     /* final negotiated KCP parameters (big-endian) */
    uint32_t kcp_interval;
    uint32_t kcp_resend;
    uint32_t kcp_nc;
    uint32_t kcp_sndwnd;
    uint32_t kcp_rcvwnd;
    uint32_t kcp_mtu;
} krtmp_welcome_t;
#pragma pack(pop)

/*
 * Packet sizes. HELLO is variable (token optional); WELCOME is fixed.
 * Computed from sizeof() so they cannot drift from the struct layout.
 */
#define KRTMP_HELLO_SIZE_MIN    (sizeof(krtmp_hello_t) - 32)   /* 52 bytes */
#define KRTMP_HELLO_SIZE_FULL   (sizeof(krtmp_hello_t))        /* 84 bytes */
#define KRTMP_WELCOME_SIZE      (sizeof(krtmp_welcome_t))      /* 40 bytes */

/*
 * Client-side handshake state machine (used by the FFmpeg client; the nginx
 * server is stateless across HELLOs). Kept here so both ends share a single
 * definition of the protocol surface.
 */
enum {
    KRTMP_HS_INIT   = 0,
    KRTMP_HS_SENT   = 1,
    KRTMP_HS_DONE   = 2,
    KRTMP_HS_FAILED = 3
};

/* Convenience test for the 4 magic bytes at the start of a packet. */
static __inline int krtmp_is_magic(const char *p) {
    return p[0] == KRTMP_MAGIC0 &&
           p[1] == KRTMP_MAGIC1 &&
           p[2] == KRTMP_MAGIC2 &&
           p[3] == KRTMP_MAGIC3;
}

#ifdef __cplusplus
}
#endif

#endif /* KCP_RTMP_PROTO_H */
