#ifndef ZPORT_PROTO_BOUNDS_H
#define ZPORT_PROTO_BOUNDS_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* Bytewise transport header validation; no dependency on C structs, which
 * may have stricter alignment than a network buffer. */
static inline size_t zbound_be16(const uint8_t *p) {
    return ((size_t)p[0]<<8)|p[1];
}
static inline bool zbound_ipv4(const uint8_t *p, size_t n) {
    if (!p || n<20 || (p[0]>>4)!=4) return false;
    size_t h=(size_t)(p[0]&15)*4u, total=zbound_be16(p+2);
    return h>=20 && h<=total && total<=n;
}
static inline bool zbound_ipv6(const uint8_t *p, size_t n) {
    return p && n>=40 && (p[0]>>4)==6 && zbound_be16(p+4)<=n-40;
}
static inline bool zbound_tcp(const uint8_t *p, size_t n) {
    if (!p || n<20) return false;
    size_t h=(size_t)(p[12]>>4)*4u;
    return h>=20 && h<=n;
}
static inline bool zbound_udp(const uint8_t *p, size_t n) {
    if (!p || n<8) return false;
    size_t total=zbound_be16(p+4);
    return total>=8 && total<=n;
}
#endif
