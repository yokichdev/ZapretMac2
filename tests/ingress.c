#include "../nfq/port_ingress.h"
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
    close(ss[0]); close(ss[1]); int pipes[2]; assert(pipe(pipes)==0); close(pipes[1]);
    assert(zport_frame_read(pipes[0],f,sizeof(f),&pkt)==0); close(pipes[0]);puts("UTUN frame/IO checks passed");
}
