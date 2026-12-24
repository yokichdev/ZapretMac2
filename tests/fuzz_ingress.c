/* Deterministic ASan/UBSan regression on synthetic UTUN byte buffers.
 * Never opens any network device. */
#include "../nfq/port_ingress.h"
#include "../nfq/proto_bounds.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <stdint.h>

static uint32_t rng=0x594F4B49u;
static unsigned random_u(void) { rng^=rng<<13; rng^=rng>>17; rng^=rng<<5; return rng; }
int main(void) {
    for(unsigned i=0; i<200000; ++i) {
        size_t n=i<512 ? i : random_u()%2048;
        uint8_t *f=malloc(n?n:1); assert(f);
        for(size_t j=0;j<n;++j) f[j]=(uint8_t)random_u();
        if (n>=5 && i%4!=3) {
            unsigned af=i%2 ? AF_INET : AF_INET6;
            for(unsigned j=0;j<4;++j) f[j]=(uint8_t)(af>>(24u-8u*j));
            f[4]=(uint8_t)(i%2 ? 0x45 : 0x60);
            if(i%4==0 && n>=44) {
                f[8]=(uint8_t)((n-44)>>8); f[9]=(uint8_t)(n-44);
            }
            if(i%4==1 && n>=24) {
                f[6]=(uint8_t)((n-4)>>8); f[7]=(uint8_t)(n-4);
            }
        }
        struct zport_packet p={0};
        int r=zport_frame_decode(f,n,&p);
        assert(r==ZPORT_IGNORED || r==ZPORT_PACKET);
        if(r==ZPORT_PACKET) {
            assert(n>=24 && p.bytes==f+4 && p.length==n-4);
            if(p.version==4) assert(n>=24 && (f[4]&15)>=5 && ((size_t)f[6]<<8|f[7])==n-4);
            else { assert(p.version==6 && n>=44 && (((size_t)f[8]<<8|f[9])+44u)==n); }
        }
        // Pure helper: short and unaligned synthetic arrays must not cause
        // out-of-bounds or unaligned struct reads while validating/checksumming.
        if (n) {
            uint8_t *ip=f+(i&1u); size_t len=n-(i&1u);
            if (zbound_ipv4(ip,len)) assert(len>=20 && zbound_be16(ip+2)<=len);
            if (zbound_ipv6(ip,len)) assert(len>=40 && zbound_be16(ip+4)<=len-40);
            if (zbound_udp(ip,len)) assert(len>=8 && zbound_be16(ip+4)>=8);
            if (zbound_tcp(ip,len)) assert(len>=20 && ((size_t)(ip[12]>>4)*4u)<=len);
            int ok=zport_ipv4_fix_checksum(ip,len);
            if (ok) {
                size_t ihl=zport_ipv4_header_length(ip,len);
                assert(ihl>=20 && ihl<=len);
                uint32_t sum=0;
                for(size_t j=0;j<ihl;j+=2) sum+=((uint32_t)ip[j]<<8)|ip[j+1];
                while (sum>>16) sum=(sum&65535u)+(sum>>16);
                assert(sum==65535u);
            }
        }
        free(f);
    }
    puts("200000 synthetic UTUN frame cases passed");
    return 0;
}
