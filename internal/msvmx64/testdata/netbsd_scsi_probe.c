#include <sys/types.h>
#include <sys/scsiio.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Exercise read-only failures through the NetBSD SCSI passthrough API. */
int
main(void)
{
    const struct {
        unsigned char cmd[10];
        unsigned char len, asc;
        unsigned int size;
    } cases[] = {
        {{0x5a, 8, 0xc8, 0, 0, 0, 0, 0, 64, 0}, 10, 0x39, 64},
        {{0x12, 1, 0xff, 0, 64, 0}, 6, 0x24, 64},
        {{0x25, 1, 0, 0, 0, 0, 0, 0, 0, 0}, 10, 0x24, 8},
        {{0x28, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 1, 0}, 10, 0x21, 512},
    };
    int fd = open("/dev/rsd0d", O_RDONLY), ok = 1;
    if (fd < 0) {
        perror("open disk");
        return 1;
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        unsigned char data[512] = {0};
        scsireq_t req = {0};
        req.flags = SCCMD_READ;
        req.timeout = 10000;
        memcpy(req.cmd, cases[i].cmd, cases[i].len);
        req.cmdlen = cases[i].len;
        req.databuf = data;
        req.datalen = cases[i].size;
        req.senselen = sizeof(req.sense);
        if (ioctl(fd, SCIOCCOMMAND, &req) < 0) {
            perror("SCIOCCOMMAND");
            ok = 0;
            continue;
        }
        printf("SCSI opcode=%02x retsts=%u status=%u used=%lu sense=%u key=%02x asc=%02x\n",
            req.cmd[0], req.retsts, req.status, req.datalen_used,
            req.senselen_used, req.sense[2] & 15, req.sense[12]);
        if (req.retsts != SCCMD_SENSE || req.status != 2 || req.datalen_used != 0 ||
            req.senselen_used < 14 || (req.sense[2] & 15) != 5 ||
            req.sense[12] != cases[i].asc)
            ok = 0;
    }
    close(fd);
    return ok ? 0 : 1;
}
