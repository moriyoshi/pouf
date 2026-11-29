#include <assert.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "libpouf_vmbus.h"

/* Independent packed Linux 6.1 SRB layout. The optional Linux oracle checks
 * these offsets against the actual pinned driver source as well. */
typedef struct __attribute__((packed)) {
    uint16_t length;
    uint8_t srb_status, scsi_status, port, path, target, lun;
    uint8_t cdb_length, sense_length, data_in, reserved;
    uint32_t transfer;
    uint8_t payload[20];
    uint16_t reserved2;
    uint8_t tag, action;
    uint32_t flags, timeout, sort;
} SCSIRequest;
typedef struct __attribute__((packed)) {
    uint32_t operation, flags, status;
    SCSIRequest srb;
} StorPacket;
_Static_assert(sizeof(StorPacket) == 64, "VSTOR packet");
_Static_assert(offsetof(StorPacket, srb.flags) == 52, "SRB flags");
_Static_assert(offsetof(StorPacket, srb.payload) == 28, "CDB/sense");

typedef struct {
    uint8_t disk[4096], dma[512];
    pthread_t owner;
    int writes, flushes, fail_dma;
    uint32_t readonly;
} Storage;
static void storage_owner(Storage *s) {
    assert(pthread_equal(s->owner, pthread_self()));
}
static int storage_info(void *opaque, int64_t *capacity, uint32_t *readonly) {
    Storage *s = opaque;
    storage_owner(s);
    *capacity = sizeof(s->disk); *readonly = s->readonly;
    return 0;
}
static int storage_read(void *opaque, int64_t offset, uint8_t *data, size_t size) {
    Storage *s = opaque; storage_owner(s);
    assert(offset >= 0 && offset + size <= sizeof(s->disk));
    memcpy(data, s->disk + offset, size);
    return 0;
}
static int storage_write(void *opaque, int64_t offset, const uint8_t *data, size_t size) {
    Storage *s = opaque; storage_owner(s);
    assert(!s->readonly && offset >= 0 && offset + size <= sizeof(s->disk));
    memcpy(s->disk + offset, data, size); s->writes++;
    return 0;
}
static int storage_flush(void *opaque) {
    Storage *s = opaque; storage_owner(s); s->flushes++; return 0;
}
static int storage_dma_read(void *opaque, uint64_t offset, uint8_t *data, size_t size) {
    Storage *s = opaque; storage_owner(s);
    assert(offset + size <= sizeof(s->dma));
    if (s->fail_dma) return -99;
    memcpy(data, s->dma + offset, size);
    return 0;
}
static int storage_dma_write(void *opaque, uint64_t offset, const uint8_t *data, size_t size) {
    Storage *s = opaque; storage_owner(s);
    assert(offset + size <= sizeof(s->dma));
    if (s->fail_dma) return -99;
    memcpy(s->dma + offset, data, size);
    return 0;
}
static StorPacket storage_packet(uint32_t op) {
    StorPacket p = {.operation = op, .flags = 1};
    return p;
}
static StorPacket storage_process(uint64_t h, Storage *s, StorPacket p, size_t size) {
    char error[256]; StorPacket out;
    assert(PoufStorProcess(h, s, (uint8_t *)&p, sizeof(p), size,
                            (uint8_t *)&out, sizeof(out), error, sizeof(error)) == 0);
    assert(error[0] == 0 && out.operation == 1);
    return out;
}
static void storage_init(uint64_t h, Storage *s) {
    const uint32_t ops[] = {7,9,10,8};
    for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
        StorPacket p = storage_packet(ops[i]);
        if (p.operation == 9) p.srb.length = 0x0602;
        StorPacket out = storage_process(h, s, p, 0);
        assert(out.status == 0);
        if (p.operation == 10) {
            uint32_t max;
            memcpy(&max, (uint8_t *)&out + 24, sizeof(max));
            assert(max == 128 * 1024);
        }
    }
}
static StorPacket storage_srb(uint8_t op, uint8_t dir, uint32_t size) {
    StorPacket p = storage_packet(3);
    p.srb.length = sizeof(p.srb);
    p.srb.cdb_length = 10; p.srb.sense_length = 20;
    p.srb.data_in = dir; p.srb.transfer = size;
    p.srb.payload[0] = op;
    if (size) {
        p.srb.flags = dir == 0 ? 0x80 : 0x40;
        p.srb.payload[5] = 2; p.srb.payload[8] = 1;
    }
    return p;
}
static void *storage_reader(void *opaque) {
    uint64_t h = *(uint64_t *)opaque;
    for (int i = 0; i < 100; i++) {
        char out[4096], error[256];
        int rc = PoufStorSnapshot(h, out, sizeof(out), error, sizeof(error));
        assert(rc == 0 || rc == -1);
    }
    return NULL;
}
void test_storage(void) {
    Storage s = {.owner = pthread_self()};
    PoufStorOps ops = {
        .abi_version = POUF_STOR_ABI_VERSION, .struct_size = sizeof(ops),
        .info = storage_info, .read = storage_read, .write = storage_write,
        .flush = storage_flush, .dma_read = storage_dma_read, .dma_write = storage_dma_write,
    };
    char error[256], state[4096];
    char serial[] = "c-archive-disk";
    ops.abi_version++;
    assert(PoufStorCreate(&ops, &s, serial, strlen(serial), error, sizeof(error)) == 0);
    ops.abi_version--;
    PoufStorOps bad = ops; bad.write = NULL;
    assert(PoufStorCreate(&bad, &s, serial, strlen(serial), error, sizeof(error)) == 0);
    uint64_t h = PoufStorCreate(&ops, &s, serial, strlen(serial), error, sizeof(error));
    assert(h && !error[0]);
    assert(PoufHeartbeatReset(h, error, sizeof(error)) < 0); /* no handle alias */
    storage_init(h, &s);
    memset(s.dma, 0x5a, sizeof(s.dma));
    StorPacket write = storage_srb(0x2a, 0, sizeof(s.dma));
    write.srb.payload[1] = 8; /* FUA */
    StorPacket out = storage_process(h, &s, write, sizeof(s.dma));
    assert(out.status == 0 && out.srb.srb_status == 1 && out.srb.transfer == 512);
    assert(s.disk[1024] == 0x5a && s.disk[1535] == 0x5a && s.disk[1536] == 0);
    assert(s.writes == 1 && s.flushes == 1);
    memset(s.dma, 0, sizeof(s.dma));
    out = storage_process(h, &s, storage_srb(0x28, 1, sizeof(s.dma)), sizeof(s.dma));
    assert(out.srb.srb_status == 1 && s.dma[0] == 0x5a && s.dma[511] == 0x5a);
    out = storage_process(h, &s, storage_srb(0x35, 2, 0), 0);
    assert(out.srb.srb_status == 1 && s.flushes == 2);
    assert(PoufStorSnapshot(h, state, sizeof(state), error, sizeof(error)) == 0);
    assert(strstr(state, "\"Writes\":1") && strstr(state, "\"BytesRead\":512"));

    /* A failed DMA must not reach the disk. Fatal calls poison the service,
     * preventing accidental retries with an uncertain completion state. */
    s.fail_dma = 1;
    assert(PoufStorProcess(h, &s, (uint8_t *)&write, sizeof(write), sizeof(s.dma),
                            (uint8_t *)&out, sizeof(out), error, sizeof(error)) < 0);
    assert(s.writes == 1 && strstr(error, "DMA read"));
    s.fail_dma = 0;
    assert(PoufStorProcess(h, &s, (uint8_t *)&write, sizeof(write), sizeof(s.dma),
                            (uint8_t *)&out, sizeof(out), error, sizeof(error)) < 0);
    assert(strstr(error, "reset required"));
    assert(PoufStorReset(h, error, sizeof(error)) == 0);
    out = storage_process(h, &s, write, sizeof(s.dma));
    assert(out.status == 0xc0000184 && s.writes == 1);
    storage_init(h, &s);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, storage_reader, &h) == 0);
    assert(PoufStorClose(h) == 0);
    assert(pthread_join(thread, NULL) == 0);
    assert(PoufStorClose(h) < 0);

    s.readonly = 1;
    h = PoufStorCreate(&ops, &s, serial, strlen(serial), error, sizeof(error));
    storage_init(h, &s);
    out = storage_process(h, &s, write, sizeof(s.dma));
    assert(out.srb.srb_status == 0x84 && out.srb.scsi_status == 2 &&
           out.srb.payload[2] == 7 && out.srb.payload[12] == 0x27 && s.writes == 1);
    assert(PoufStorClose(h) == 0);
    s.readonly = 0;
    h = PoufStorCreate(&ops, &s, serial, strlen(serial), error, sizeof(error));
    assert(h);
    storage_init(h, &s);
    StorPacket write12 = storage_srb(0xaa, 0, sizeof(s.dma));
    write12.srb.cdb_length = 12;
    write12.srb.payload[1] = 8; /* FUA */
    write12.srb.payload[8] = 0;
    write12.srb.payload[9] = 1;
    memset(s.dma, 0x6b, sizeof(s.dma));
    out = storage_process(h, &s, write12, sizeof(s.dma));
    assert(out.srb.srb_status == 1 && out.srb.transfer == 512 &&
           s.writes == 2 && s.flushes == 3 && s.disk[1024] == 0x6b);
    assert(PoufStorClose(h) == 0);
    puts("StorVSP C archive ABI: negotiation, DMA, disk I/O, FUA, reset, failures, close passed");
}
