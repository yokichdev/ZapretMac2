#include "../nfq/port_ingress.h"
#include "../nfq/proto_bounds.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
    static uint8_t f[ZPORT_FRAME_CAP]; struct zport_packet pkt;
    f[3]=AF_INET; f[4]=0x45; f[7]=20;
    assert(zport_frame_decode(f,24,&pkt)==1 && pkt.bytes==f+4 && pkt.length==20 && pkt.version==4);
    assert(zport_frame_decode(f,23,&pkt)==2);
    f[4]=0x44; assert(zport_frame_decode(f,24,&pkt)==2);
    f[4]=0x60; assert(zport_frame_decode(f,44,&pkt)==2);
    f[3]=AF_INET6; assert(zport_frame_decode(f,44,&pkt)==1 && pkt.version==6);
    f[8]=255; f[9]=255; assert(zport_frame_decode(f,sizeof(f),&pkt)==1 && pkt.length==65575);
    assert(zport_frame_decode(f,0,&pkt)==2 && zport_frame_decode(f,4,&pkt)==2);
    assert(zport_frame_read(-1,f,4,&pkt)==-1 && errno==EINVAL);
    int ss[2]; assert(socketpair(AF_UNIX,SOCK_DGRAM,0,ss)==0);
    uint8_t d[24]={0}; d[3]=AF_INET;d[4]=0x45;d[7]=20;
    assert(write(ss[0],d,sizeof(d))==24 && zport_frame_read(ss[1],f,sizeof(f),&pkt)==1);
    // A longer datagram has a fully valid 24-byte prefix. Reject truncation.
    uint8_t long_d[25]={0}; memcpy(long_d,d,sizeof(d));
    assert(write(ss[0],long_d,sizeof(long_d))==25);
    assert(zport_frame_read(ss[1],f,sizeof(d),&pkt)==ZPORT_IGNORED && !pkt.bytes && !pkt.length);
    assert(write(ss[0],d,sizeof(d))==24);
    assert(zport_frame_read(ss[1],f,sizeof(d),&pkt)==ZPORT_PACKET);
    close(ss[0]); close(ss[1]); assert(socketpair(AF_UNIX,SOCK_STREAM,0,ss)==0); close(ss[0]);
    assert(zport_frame_read(ss[1],f,sizeof(f),&pkt)==ZPORT_END && !pkt.bytes); close(ss[1]);
    assert(zport_frame_read(-1,f,sizeof(f),&pkt)==ZPORT_ERROR && errno==EBADF && !pkt.bytes);
    uint32_t unit=99; assert(zport_parse_utun_unit("51",&unit) && unit==51);
    assert(zport_parse_utun_unit("1024",&unit) && unit==1024);
    const char *bad_units[]={"", "0", "1025", "51x", "51 ", "-51", "+51", "999999999999999999999"};
    for (size_t i=0;i<sizeof(bad_units)/sizeof(*bad_units);++i)
        assert(!zport_parse_utun_unit(bad_units[i],&unit) && unit==1024);
    uint8_t mac[6]={0}; const uint8_t correct[]={0,1,2,0xa,0xff,0xbe};
    assert(zport_parse_mac("0:01:2:a:FF:bE",mac) && !memcmp(mac,correct,6));
    const char *bad_macs[]={"", "0:1:2:3:4:", "aa:bb:cc:dd:ee:ffjunk", "1:2:3:4:5:6:7", "100:1:2:3:4:5", "+0:1:2:3:4:5", "0x0:1:2:3:4:5", "999999999999999999:1:2:3:4:5"};
    for (size_t i=0;i<sizeof(bad_macs)/sizeof(*bad_macs);++i)
        assert(!zport_parse_mac(bad_macs[i],mac) && !memcmp(mac,correct,6));
    // Known IPv4 header checksum (20 bytes), deliberately misaligned:
    uint8_t h[25]={0};
    const uint8_t v4[]={0x45,0x00,0x00,0x73,0x00,0x00,0x40,0x00,0x40,0x11,0,0,0xc0,0xa8,0,1,0xc0,0xa8,0,0xc7};
    memcpy(h+1,v4,sizeof(v4)); assert(zport_ipv4_fix_checksum(h+1,sizeof(v4)));
    assert(h[11]==0xb8 && h[12]==0x61);
    h[1]=0x4f; assert(!zport_ipv4_fix_checksum(h+1,sizeof(v4)));
    h[1]=0x45; assert(!zport_ipv4_fix_checksum(h+1,19));
    assert(!zport_ipv4_fix_checksum(NULL,20));
    uint8_t transport[65]={0};
    uint8_t *t=transport+1; // deliberately not aligned
    t[12]=0x40; assert(!zbound_tcp(t,20));
    t[12]=0x50; assert(zbound_tcp(t,20) && !zbound_tcp(t,19));
    t[12]=0xf0; assert(zbound_tcp(t,60) && !zbound_tcp(t,59));
    t[4]=0; t[5]=7; assert(!zbound_udp(t,8));
    t[5]=8; assert(zbound_udp(t,8) && !zbound_udp(t,7));
    t[5]=9; assert(!zbound_udp(t,8));
    t[0]=0x44; t[2]=0;t[3]=20; assert(!zbound_ipv4(t,20));
    t[0]=0x45; assert(zbound_ipv4(t,20));
    t[3]=19; assert(!zbound_ipv4(t,20));
    t[3]=21; assert(!zbound_ipv4(t,20));
    t[0]=0x60; t[4]=0;t[5]=1;
    assert(zbound_ipv6(t,41) && !zbound_ipv6(t,40));
    puts("UTUN frame, IO, configuration, IPv4 checksum and protocol bounds checks passed");
}
