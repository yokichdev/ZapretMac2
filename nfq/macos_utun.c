#ifdef __APPLE__

#include "macos_utun.h"
#include "port_ingress.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if_utun.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>

static int close_error(int fd)
{
	int saved=errno;
	close(fd);
	errno=saved;
	return -1;
}

int macos_utun_open(char *ifname, unsigned long ifname_size)
{
	const char *unit_text = getenv("ZAPRET_UTUN_UNIT");
	uint32_t unit = 51;
	if (!ifname || !ifname_size || ifname_size>UINT_MAX ||
		(unit_text && *unit_text && !zport_parse_utun_unit(unit_text,&unit)))
	{
		errno = EINVAL;
		return -1;
	}

	ifname[0]='\0';
	int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	if (fd < 0) return -1;
	if (fcntl(fd,F_SETFD,FD_CLOEXEC)<0) return close_error(fd);
	struct ctl_info info;
	memset(&info, 0, sizeof(info));
	strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name));
	if (ioctl(fd, CTLIOCGINFO, &info) < 0)
	{
		return close_error(fd);
	}

	struct sockaddr_ctl addr;
	memset(&addr, 0, sizeof(addr));
	addr.sc_len = sizeof(addr);
	addr.sc_family = AF_SYSTEM;
	addr.ss_sysaddr = AF_SYS_CONTROL;
	addr.sc_id = info.ctl_id;
	addr.sc_unit = (uint32_t)unit;
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
	{
		return close_error(fd);
	}

	socklen_t len = (socklen_t)ifname_size;
	if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &len) < 0)
	{
		return close_error(fd);
	}
	if (!len || len>ifname_size || !memchr(ifname,'\0',len) || !ifname[0])
	{
		errno=EIO;
		return close_error(fd);
	}
	return fd;
}

#endif
