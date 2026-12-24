#ifdef __APPLE__

#include "macsend.h"
#include "port_ingress.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netinet/ip.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int bpf_fd = -1;
static uint8_t source_mac[ETHER_ADDR_LEN];
static uint8_t gateway4_mac[ETHER_ADDR_LEN];
static uint8_t gateway6_mac[ETHER_ADDR_LEN];

static bool get_interface_mac(const char *ifname, uint8_t mac[ETHER_ADDR_LEN])
{
	struct ifaddrs *all = NULL;
	bool found = false;
	if (getifaddrs(&all) < 0) return false;
	for (struct ifaddrs *item = all; item; item = item->ifa_next)
	{
		if (!item->ifa_addr || !item->ifa_name || item->ifa_addr->sa_family != AF_LINK || strcmp(item->ifa_name, ifname))
			continue;
		struct sockaddr_dl *link = (struct sockaddr_dl *)item->ifa_addr;
		size_t start=offsetof(struct sockaddr_dl,sdl_data);
		if (link->sdl_len<start || link->sdl_alen != ETHER_ADDR_LEN ||
			(size_t)link->sdl_nlen+ETHER_ADDR_LEN>(size_t)link->sdl_len-start) continue;
		memcpy(mac, LLADDR(link), ETHER_ADDR_LEN);
		found = true;
		break;
	}
	freeifaddrs(all);
	return found;
}

bool macsend_preinit(void)
{
	const char *ifname = getenv("ZAPRET_IFACE");
	const char *gateway = getenv("ZAPRET_GATEWAY_MAC");
	const char *gateway6 = getenv("ZAPRET_GATEWAY6_MAC");
	char path[32];
	struct ifreq request;
	unsigned int datalink = 0;
	unsigned int complete_header = 1;

	if (!ifname || !*ifname || strlen(ifname)>=sizeof(request.ifr_name))
	{
		errno = EINVAL;
		return false;
	}
	if (!zport_parse_mac(gateway, gateway4_mac))
	{
		errno = EINVAL;
		return false;
	}
	if (!gateway6 || !*gateway6)
		memcpy(gateway6_mac, gateway4_mac, ETHER_ADDR_LEN);
	else if (!zport_parse_mac(gateway6, gateway6_mac))
	{
		errno=EINVAL;
		return false;
	}
	if (!get_interface_mac(ifname, source_mac))
	{
		errno = ENODEV;
		return false;
	}

	for (unsigned int i = 0; i < 256; i++)
	{
		snprintf(path, sizeof(path), "/dev/bpf%u", i);
		bpf_fd = open(path, O_RDWR | O_CLOEXEC);
		if (bpf_fd >= 0) break;
		if (errno != EBUSY) return false;
	}
	if (bpf_fd < 0) return false;

	memset(&request, 0, sizeof(request));
	strlcpy(request.ifr_name, ifname, sizeof(request.ifr_name));
	if (ioctl(bpf_fd, BIOCSETIF, &request) < 0 ||
		ioctl(bpf_fd, BIOCGDLT, &datalink) < 0) goto fail;
	if (datalink != DLT_EN10MB) { errno=EPROTONOSUPPORT; goto fail; }
	if (ioctl(bpf_fd, BIOCSHDRCMPLT, &complete_header) < 0) goto fail;
	return true;
fail:
	{
		int saved=errno;
		macsend_cleanup();
		errno=saved;
		return false;
	}
}

void macsend_cleanup(void)
{
	if (bpf_fd >= 0) close(bpf_fd);
	bpf_fd = -1;
}

bool macsend_packet(sa_family_t family, const void *packet, size_t length)
{
	if (bpf_fd < 0 || !packet || !length || length > 65535)
	{
		errno = EINVAL;
		return false;
	}
	const uint8_t *bytes=packet;
	uint16_t type;
	if (family == AF_INET)
	{
		if (!zport_ipv4_header_length(bytes,length)) { errno=EINVAL; return false; }
		type=htons(ETHERTYPE_IP);
	}
	else if (family == AF_INET6)
	{
		if (length<40 || (bytes[0]>>4)!=6) { errno=EINVAL; return false; }
		type=htons(ETHERTYPE_IPV6);
	}
	else { errno=EAFNOSUPPORT; return false; }
	uint8_t frame[ETHER_HDR_LEN + 65535];
	memcpy(frame,family == AF_INET6 ? gateway6_mac : gateway4_mac,ETHER_ADDR_LEN);
	memcpy(frame+ETHER_ADDR_LEN,source_mac,ETHER_ADDR_LEN);
	memcpy(frame+2*ETHER_ADDR_LEN,&type,sizeof(type));
	memcpy(frame+ETHER_HDR_LEN,packet,length);
	if (family==AF_INET && !zport_ipv4_fix_checksum(frame+ETHER_HDR_LEN,length))
	{
		errno=EINVAL;
		return false;
	}
	size_t frame_length=ETHER_HDR_LEN+length;
	ssize_t n;
	do { n=write(bpf_fd,frame,frame_length); } while (n<0 && errno==EINTR);
	if (n<0) return false;
	if ((size_t)n!=frame_length) { errno=EIO; return false; }
	return true;
}

#endif
