#include "port_ingress.h"
#include <sys/socket.h>
#include <sys/uio.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>

int zport_parse_utun_unit(const char *text, uint32_t *unit) {
    if (!text || !*text || !unit) return 0;
    uint32_t n=0;
    for (; *text; ++text) {
        if (*text<'0' || *text>'9' || n>1024u/10u) return 0;
        n=n*10u+(unsigned)(*text-'0');
        if (n>1024u) return 0;
    }
    if (!n) return 0;
    *unit=n;
    return 1;
}
static int hex_digit(unsigned char c) {
    if (c>='0' && c<='9') return c-'0';
    if (c>='A' && c<='F') return c-'A'+10;
    if (c>='a' && c<='f') return c-'a'+10;
    return -1;
}
int zport_parse_mac(const char *text, uint8_t mac[6]) {
    if (!text || !mac) return 0;
    uint8_t parsed[6];
    for (size_t i=0;i<6;++i) {
        int a=hex_digit((unsigned char)*text);
        if (a<0) return 0;
        ++text;
        int b=hex_digit((unsigned char)*text);
        parsed[i]=(uint8_t)a;
        if (b>=0) {
            parsed[i]=(uint8_t)(a*16+b);
            ++text;
        }
        if (i<5) {
            if (*text!=':') return 0;
            ++text;
        } else if (*text!='\0') return 0;
    }
    memcpy(mac,parsed,sizeof(parsed));
    return 1;
}
size_t zport_ipv4_header_length(const uint8_t *packet, size_t length) {
    if (!packet || length<20 || (packet[0]>>4)!=4) return 0;
    size_t ihl=(size_t)(packet[0]&15)*4u;
    return ihl>=20 && ihl<=length ? ihl : 0;
}
/* Ethernet payload begins at a potentially unaligned address. Access its
   IPv4 header only as bytes; never dereference an unaligned C struct. */
int zport_ipv4_fix_checksum(uint8_t *packet, size_t length) {
    size_t ihl=zport_ipv4_header_length(packet,length);
    if (!ihl) return 0;
    packet[10]=0; packet[11]=0;
    uint32_t sum=0;
    for (size_t i=0;i<ihl;i+=2)
        sum+=((uint32_t)packet[i]<<8)|packet[i+1];
    while (sum>>16) sum=(sum&0xffffu)+(sum>>16);
    uint16_t checksum=(uint16_t)~sum;
    packet[10]=(uint8_t)(checksum>>8);
    packet[11]=(uint8_t)checksum;
    return 1;
}
/* Decode bytewise; packet reads are not required to be naturally aligned. */
int zport_frame_decode(uint8_t *frame, size_t n, struct zport_packet *out) {
    if (!out) return ZPORT_IGNORED;
    *out=(struct zport_packet){0};
    if (!frame || n<5 || n>ZPORT_FRAME_CAP) return ZPORT_IGNORED;
    unsigned af=((unsigned)frame[0]<<24)|((unsigned)frame[1]<<16)|((unsigned)frame[2]<<8)|frame[3];
    uint8_t *p=frame+4; size_t len=n-4; unsigned version=p[0]>>4;
    if (af == AF_INET && version == 4) {
        if (!zport_ipv4_header_length(p,len) || (((size_t)p[2]<<8)|p[3])!=len)
            return ZPORT_IGNORED;
    } else if (af == AF_INET6 && version == 6) {
        if (len<40 || 40u+(((unsigned)p[4]<<8)|p[5])!=len) return ZPORT_IGNORED;
    } else return ZPORT_IGNORED;
    *out=(struct zport_packet){p,len,version};
    return ZPORT_PACKET;
}
int zport_frame_read(int fd, uint8_t *frame, size_t cap, struct zport_packet *out) {
    if (out) *out=(struct zport_packet){0};
    if (!frame || !out || cap<5) { errno=EINVAL; return ZPORT_ERROR; }
    /* Unlike read(), recvmsg() reports MSG_TRUNC: do not accidentally accept
       an oversized datagram whose truncated prefix looks like a complete IP packet. */
    struct iovec iov={frame,cap<ZPORT_FRAME_CAP?cap:ZPORT_FRAME_CAP};
    struct msghdr msg={0};
    msg.msg_iov=&iov; msg.msg_iovlen=1;
    ssize_t n;
    do { msg.msg_flags=0; n=recvmsg(fd,&msg,0); } while (n<0 && errno==EINTR);
    if (n<0) return ZPORT_ERROR;
    if (msg.msg_flags&MSG_TRUNC) return ZPORT_IGNORED;
    if (n==0) return ZPORT_END;
    return zport_frame_decode(frame,(size_t)n,out);
}
