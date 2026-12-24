#ifndef ZPORT_INGRESS_H
#define ZPORT_INGRESS_H
#include <stddef.h>
#include <stdint.h>
/* utun datagrams: 4-byte big endian protocol family, followed by an L3 packet.
   IPv6 jumbograms are intentionally outside the supported interface MTU. */
#define ZPORT_FRAME_CAP (4u + 40u + 65535u)
enum zport_read { ZPORT_ERROR=-1, ZPORT_END=0, ZPORT_PACKET=1, ZPORT_IGNORED=2 };
struct zport_packet { uint8_t *bytes; size_t length; unsigned version; };
int zport_frame_decode(uint8_t *frame, size_t count, struct zport_packet *out);
int zport_frame_read(int fd, uint8_t *frame, size_t capacity, struct zport_packet *out);
#endif
