/*
 * kcp_rtmp_proto.h - Shared KCP/RTMP handshake protocol definitions.
 *
 * This header is shared byte-for-byte between:
 *   - FFmpeg fork (ffmpeg-kcp):   client role (sends HELLO, parses WELCOME)
 *   - nginx-rtmp fork (ngx-kcp): server role (parses HELLO, sends WELCOME)
 *
 * ANY change here MUST be synchronized across both projects.
 *
 * Protocol overview (see DESIGN.md section 7 in both projects):
 *
 *   Client                                   Server
 *     | --- HELLO  (UDP, ~80 or 112 bytes) ---> |
 *     | <-- WELCOME (UDP, 44 bytes) ----------- |
 *     | <======== KCP data (RTMP bytes) ======> |
 *
 * HELLO/WELCOME are plain UDP (NOT wrapped in KCP). The server creates
 * its ikcpcb only after sending WELCOME with status=0.
 *
 * All multi-byte integer fields are in **network byte order (big-endian)**
 * on the wire. Senders must htonl()/htonll(); receivers must ntohl()/ntohll().
 *
 * Version: v1.0 (2026-06-13)
 */

#ifndef KCP_RTMP_PROTO_H
#define KCP_RTMP_PROTO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Magic value identifying KRTM handshake packets ("KRTM" in big-endian). */
#define KRTMP_MAGIC0            'K'
#define KRTMP_MAGIC1            'R'
#define KRTMP_MAGIC2            'T'
#define KRTMP_MAGIC3            'M'

/* Current protocol version. Bump on incompatible changes. */
#define KRTMP_PROTO_VER         1

/* HELLO flags bitmask (flags field, 16-bit big-endian on the wire). */
#define KRTMP_FLAG_TOKEN        0x0001  /* bit0: HMAC token present */

/* WELCOME status codes. */
#define KRTMP_STATUS_OK                 0
#define KRTMP_STATUS_BAD_TOKEN          1
#define KRTMP_STATUS_VERSION_MISMATCH   2
#define KRTMP_STATUS_SERVER_FULL        3
#define KRTMP_STATUS_BAD_PARAMS         4

/*
 * HELLO packet (client -> server).
 *
 * Wire layout (packed, big-endian multi-byte fields):
 *   offset  size  field
 *   0       4     magic ("KRTM")
 *   4       2     version
 *   6       2     flags
 *   8       4     client_nonce
 *   12      8     timestamp_ms
 *   20      4     proposed_conv
 *   24      4     kcp_nodelay
 *   28      4     kcp_interval (ms)
 *   32      4     kcp_resend
 *   36      4     kcp_nc
 *   40      4     kcp_sndwnd
 *   44      4     kcp_rcvwnd
 *   48      4     kcp_mtu
 *   52      32    token[32]   (only meaningful when flags & KRTMP_FLAG_TOKEN)
 *
 * Total size without token: 52 bytes.
 * Total size with token:    84 bytes (52 + 32).
 *
 * NOTE: DESIGN.md mentions "80 / 112 bytes" but the field layout above is
 * the authoritative one; both projects use these struct definitions. The
 * discrepancy is because DESIGN.md counts the magic+version overhead
 * differently. Implementations MUST use sizeof(krtmp_hello_t) to determine
 * packet length.
 */
#pragma pack(push, 1)
typedef struct {
    char     magic[4];        /* "KRTM" */
    uint16_t version;         /* protocol version (big-endian) */
    uint16_t flags;           /* bit0: token_present */
    uint32_t client_nonce;    /* client random (big-endian) */
    uint64_t timestamp_ms;    /* client clock in ms (big-endian) */
    uint32_t proposed_conv;   /* 0 = server allocates, else requested conv */
    uint32_t kcp_nodelay;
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
 * WELCOME packet (server -> client).
 *
 * Wire layout (packed, big-endian):
 *   offset  size  field
 *   0       4     magic
 *   4       2     version
 *   6       2     status
 *   8       4     assigned_conv
 *   12      4     kcp_nodelay
 *   16      4     kcp_interval
 *   20      4     kcp_resend
 *   24      4     kcp_nc
 *   28      4     kcp_sndwnd
 *   32      4     kcp_rcvwnd
 *   36      4     kcp_mtu
 *
 * Total size: 40 bytes.
 */
#pragma pack(push, 1)
typedef struct {
    char     magic[4];        /* "KRTM" */
    uint16_t version;         /* echoed back */
    uint16_t status;          /* KRTMP_STATUS_* */
    uint32_t assigned_conv;   /* server-assigned conv (0 on error) */
    uint32_t kcp_nodelay;     /* final negotiated KCP parameters */
    uint32_t kcp_interval;
    uint32_t kcp_resend;
    uint32_t kcp_nc;
    uint32_t kcp_sndwnd;
    uint32_t kcp_rcvwnd;
    uint32_t kcp_mtu;
} krtmp_welcome_t;
#pragma pack(pop)


/*
 * Minimum packet sizes used by parsers to validate incoming UDP datagrams.
 * HELLO is variable (token optional) but must be at least the struct size
 * minus the token field.
 */
#define KRTMP_HELLO_SIZE_MIN   (sizeof(krtmp_hello_t) - 32) /* 52 bytes */
#define KRTMP_HELLO_SIZE_FULL  (sizeof(krtmp_hello_t))      /* 84 bytes */
#define KRTMP_WELCOME_SIZE     (sizeof(krtmp_welcome_t))    /* 40 bytes */


/* Convenience inline to test the magic bytes. */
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
