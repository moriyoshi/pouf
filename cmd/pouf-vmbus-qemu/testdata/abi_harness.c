#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "libpouf_vmbus.h"

typedef struct {
    uint64_t generation, tx;
    pthread_t owner;
    uint32_t open;
    uint8_t sent[72], reply[72];
    size_t sent_size, reply_size;
    int full, receive_error;
} Channel;

static uint16_t read16(const uint8_t *p) { return (uint16_t)p[0] | (uint16_t)p[1] << 8; }
static uint64_t read64(const uint8_t *p) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) value |= (uint64_t)p[i] << (i * 8);
    return value;
}
static void write64(uint8_t *p, uint64_t value) {
    for (int i = 0; i < 8; i++) p[i] = value >> (i * 8);
}
static int info(void *opaque, uint64_t *generation, uint32_t *open) {
    Channel *c = opaque; assert(pthread_equal(c->owner, pthread_self())); *generation = c->generation; *open = c->open;
    return POUF_IO_OK;
}
static int send_packet(void *opaque, uint16_t type, uint16_t flags,
                       uint64_t transaction, const uint8_t *data, size_t size) {
    Channel *c = opaque; assert(pthread_equal(c->owner, pthread_self()));
    if (c->full) return POUF_IO_AGAIN;
    assert(type == 6 && flags == 0 && size <= sizeof(c->sent));
    memset(c->sent, 0, sizeof(c->sent));
    memcpy(c->sent, data, size);
    c->sent_size = (size + 7) & ~(size_t)7; /* QEMU ring padding */
    c->tx = transaction;
    return POUF_IO_OK;
}
static int receive_packet(void *opaque, uint16_t *type, uint16_t *flags,
                          uint64_t *transaction, uint8_t *data, size_t capacity,
                          size_t *size) {
    Channel *c = opaque; assert(pthread_equal(c->owner, pthread_self()));
    if (c->receive_error) return -99;
    if (!c->reply_size) return POUF_IO_AGAIN;
    assert(c->reply_size <= capacity);
    *type = 6; *flags = 0; *transaction = c->tx; *size = c->reply_size;
    memcpy(data, c->reply, c->reply_size);
    c->reply_size = 0;
    return POUF_IO_OK;
}
static void reply(Channel *c) {
    memcpy(c->reply, c->sent, c->sent_size);
    c->reply[25] = 5; /* IC TRANSACTION | RESPONSE */
    if (read16(c->reply + 12) == 1) {
        write64(c->reply + 28, read64(c->reply + 28) + 1);
    }
    c->reply_size = c->sent_size;
}
static void snapshot(uint64_t h, const char *expected) {
    char out[4096], error[256];
    assert(PoufHeartbeatSnapshot(h, out, sizeof(out), error, sizeof(error)) == 0);
    assert(strstr(out, expected));
}
static void *reader(void *opaque) {
    uint64_t handle = *(uint64_t *)opaque;
    for (int i = 0; i < 100; i++) {
        char out[4096], error[256];
        int ret = PoufHeartbeatSnapshot(handle, out, sizeof(out), error, sizeof(error));
        assert(ret == 0 || ret == -1);
    }
    return NULL;
}
void test_storage(void);
void test_partition(void);
void test_partition_disk(void);
void test_partition_network(void);
void test_partition_kvp_exchange(void);
void test_partition_x64(void);
void test_partition_lazy_timer(void);
void test_partition_timer_pump(void);
void test_partition_netbsd_x64(void);
void test_partition_arm64(void);
void test_msvm_x64(void);
int main(void) {
    test_storage();
    test_partition();
    test_partition_disk();
    test_partition_network();
    test_partition_kvp_exchange();
    test_partition_x64();
    test_partition_lazy_timer();
    test_partition_timer_pump();
    test_partition_netbsd_x64();
    test_partition_arm64();
    test_msvm_x64();
    PoufVMBusOps ops = {
        .abi_version = POUF_VMBUS_ABI_VERSION, .struct_size = sizeof(ops),
        .info = info, .send = send_packet, .receive = receive_packet,
    };
    Channel c = {.generation = 1, .open = 1};
    c.owner = pthread_self();
    char error[256], tiny[1] = {'X'}, out[4096];
    ops.abi_version++;
    assert(PoufHeartbeatCreate(&ops, &c, error, sizeof(error)) == 0);
    assert(error[0]);
    ops.abi_version--;
    PoufVMBusOps missing = ops; missing.receive = NULL;
    assert(PoufHeartbeatCreate(&missing, &c, error, sizeof(error)) == 0);
    uint64_t h = PoufHeartbeatCreate(&ops, &c, error, sizeof(error));
    assert(h && !error[0]);
    assert(PoufHeartbeatTick(h, 0, error, sizeof(error)) == 0);
    assert(c.tx == 1 && c.sent_size == 48 && read16(c.sent + 12) == 0);
    snapshot(h, "\"Alive\":false");
    reply(&c);
    assert(PoufHeartbeatTick(h, 1000000, error, sizeof(error)) == 0);
    assert(c.tx == 2 && read16(c.sent + 12) == 1 && read64(c.sent + 28) == 0);
    snapshot(h, "\"Negotiated\":true");
    snapshot(h, "\"Alive\":false");
    reply(&c);
    assert(PoufHeartbeatTick(h, 2000000, error, sizeof(error)) == 0);
    snapshot(h, "\"Alive\":true");
    assert(PoufHeartbeatSnapshot(h, out, 1, error, sizeof(error)) < 0);
    assert(strstr(error, "small"));
    assert(PoufHeartbeatSnapshot(0, out, sizeof(out), tiny, sizeof(tiny)) < 0);
    assert(tiny[0] == 0);
    c.full = 1;
    assert(PoufHeartbeatTick(h, 3000000000LL, error, sizeof(error)) == 0);
    snapshot(h, "\"RequestsSent\":2");
    c.full = 0;
    assert(PoufHeartbeatTick(h, 4000000000LL, error, sizeof(error)) == 0);
    assert(c.tx == 3);
    reply(&c);
    c.reply[24]++; /* Invalid inner transaction, despite valid outer ID. */
    assert(PoufHeartbeatTick(h, 4001000000LL, error, sizeof(error)) < 0);
    assert(strstr(error, "invalid Hyper-V heartbeat response"));
    snapshot(h, "\"Alive\":false");
    assert(PoufHeartbeatTick(h, 4002000000LL, error, sizeof(error)) < 0);
    assert(PoufHeartbeatReset(h, error, sizeof(error)) == 0);
    c.generation++;
    assert(PoufHeartbeatTick(h, 0, error, sizeof(error)) == 0);
    assert(c.tx == 4); /* Request IDs are not reused across reset. */
    c.receive_error = 1;
    assert(PoufHeartbeatTick(h, 1000000, error, sizeof(error)) < 0);
    assert(strstr(error, "-99"));
    assert(PoufHeartbeatReset(h, error, sizeof(error)) == 0);
    c.receive_error = 0; c.open = 0;
    assert(PoufHeartbeatTick(h, 0, error, sizeof(error)) == 0);
    snapshot(h, "\"State\":\"closed\"");
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) assert(!pthread_create(&threads[i], NULL, reader, &h));
    assert(PoufHeartbeatClose(h) == 0);
    for (int i = 0; i < 4; i++) assert(!pthread_join(threads[i], NULL));
    assert(PoufHeartbeatClose(h) < 0);
    assert(PoufHeartbeatTick(h, 0, error, sizeof(error)) < 0);
    puts("C archive ABI: negotiation, heartbeat, backpressure, reset, errors and concurrent close passed");
    return 0;
}
