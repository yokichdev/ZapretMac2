#ifdef __APPLE__
#include "port_ingress.h"
#include <sys/socket.h>
#include <errno.h>
#include <unistd.h>
/* Decode bytewise; packet reads are not required to be naturally aligned. */
int zport_frame_decode(uint8_t *frame, size_t n, struct zport_packet *out) {
    if (!frame || !out || n < 5 || n > ZPORT_FRAME_CAP) return ZPORT_IGNORED;
    unsigned af=((unsigned)frame[0]<<24)|((unsigned)frame[1]<<16)|((unsigned)frame[2]<<8)|frame[3];
    uint8_t *p=frame+4; size_t len=n-4; unsigned version=p[0]>>4;
    if (af == AF_INET && version == 4) {
        if (len < 20) return ZPORT_IGNORED;
        unsigned ihl=(unsigned)(p[0]&15)*4, declared=((unsigned)p[2]<<8)|p[3];
        if (ihl < 20 || ihl>len || declared!=len) return ZPORT_IGNORED;
    } else if (af == AF_INET6 && version == 6) {
        if (len<40 || 40u+(((unsigned)p[4]<<8)|p[5])!=len) return ZPORT_IGNORED;
    } else return ZPORT_IGNORED;
    *out=(struct zport_packet){p,len,version};
    return ZPORT_PACKET;
}
int zport_frame_read(int fd, uint8_t *frame, size_t cap, struct zport_packet *out) {
    if (!frame || !out || cap<ZPORT_FRAME_CAP) { errno=EINVAL; return ZPORT_ERROR; }
    ssize_t n;
    do { n=read(fd,frame,cap); } while (n<0 && errno==EINTR);
    if (n<0) return ZPORT_ERROR;
    if (n==0) return ZPORT_END;
    return zport_frame_decode(frame,(size_t)n,out);
}
#endif
