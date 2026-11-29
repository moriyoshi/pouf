#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "libpouf_vmbus.h"

typedef struct {
    uint32_t abi_version, struct_size;
    const PoufPartitionDiskOps *disk_ops;
    void *disk_opaque;
    uint8_t disk_id[16];
    const char *disk_serial;
    size_t disk_serial_size;
    const PoufPartitionNetOps *net_ops;
    void *net_opaque;
    uint8_t net_id[16];
    uint8_t mac[6];
} LegacyPartitionDevices;
_Static_assert(sizeof(LegacyPartitionDevices) == offsetof(PoufPartitionDevices, optical_ops),
               "version 1 device layout changed");
typedef struct {
    uint32_t abi_version, struct_size;
    const PoufPartitionDiskOps *disk_ops;
    void *disk_opaque;
    uint8_t disk_id[16];
    const char *disk_serial;
    size_t disk_serial_size;
    const PoufPartitionNetOps *net_ops;
    void *net_opaque;
    uint8_t net_id[16];
    uint8_t mac[6];
    const PoufPartitionDiskOps *optical_ops;
    void *optical_opaque;
    uint8_t optical_id[16];
    const char *optical_serial;
    size_t optical_serial_size;
} Version2PartitionDevices;
_Static_assert(sizeof(Version2PartitionDevices) == offsetof(PoufPartitionDevices, enable_kvp),
               "version 2 device layout changed");

typedef struct {
    _Alignas(8) uint8_t ram[0x100000];
    uint8_t disk[4096];
    pthread_t owner;
    unsigned interrupts, auto_interrupts;
    uint8_t auto_vector;
    unsigned opens, closes, reads, writes;
    int fail_close;
    unsigned net_opens, net_closes, net_sends;
    int net_blocked, net_ready, fail_net_close;
    uint8_t net_frame[POUF_PARTITION_MAX_FRAME];
    size_t net_size, net_receive_capacity, net_send_size;
    uint16_t net_send_vlan;
    int64_t net_clock;
    int hc_active, assist_active[2], fail_overlay;
    uint64_t hc_page, assist_page[2];
    int blocked;
    uint64_t synic_message[2], synic_event[2];
    uint8_t saved_message[2][4096], saved_event[2][4096];
    int fail_synic;
} PartitionVM;

static int range(PartitionVM *vm, uint64_t gpa, uint64_t size) {
    assert(pthread_equal(vm->owner, pthread_self()));
    return gpa <= sizeof(vm->ram) && size <= sizeof(vm->ram) - gpa ? 0 : -1;
}
static int validate(void *opaque, uint64_t gpa, uint64_t size) {
    return range(opaque, gpa, size);
}
static int read_ram(void *opaque, uint64_t gpa, uint8_t *dst, size_t size) {
    PartitionVM *vm = opaque;
    if (range(vm, gpa, size)) return -1;
    memcpy(dst, vm->ram + gpa, size);
    return 0;
}
static int write_ram(void *opaque, uint64_t gpa, const uint8_t *src, size_t size) {
    PartitionVM *vm = opaque;
    if (range(vm, gpa, size)) return -1;
    memcpy(vm->ram + gpa, src, size);
    return 0;
}
static int load32(void *opaque, uint64_t gpa, uint32_t *value) {
    PartitionVM *vm = opaque;
    if ((gpa & 3) || range(vm, gpa, 4)) return -1;
    *value = atomic_load_explicit((_Atomic uint32_t *)(void *)(vm->ram + gpa), memory_order_seq_cst);
    return 0;
}
static int store32(void *opaque, uint64_t gpa, uint32_t value) {
    PartitionVM *vm = opaque;
    if ((gpa & 3) || range(vm, gpa, 4)) return -1;
    atomic_store_explicit((_Atomic uint32_t *)(void *)(vm->ram + gpa), value, memory_order_seq_cst);
    return 0;
}
static int or32(void *opaque, uint64_t gpa, uint32_t mask, uint32_t *previous) {
    PartitionVM *vm = opaque;
    if ((gpa & 3) || range(vm, gpa, 4)) return -1;
    *previous = atomic_fetch_or_explicit((_Atomic uint32_t *)(void *)(vm->ram + gpa), mask, memory_order_seq_cst);
    return 0;
}
static int inject(void *opaque, uint32_t vp, uint8_t vector) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    assert(vp == 0 && vector == 0x51);
    if (vm->blocked) return POUF_IO_AGAIN;
    vm->interrupts++;
    return POUF_IO_OK;
}
static int inject_auto_eoi(void *opaque, uint32_t vp, uint8_t vector) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    assert(vp == 0 && vector == (vm->auto_vector ? vm->auto_vector : 0x51));
    if (vm->blocked) return POUF_IO_AGAIN;
    vm->auto_interrupts++;
    return POUF_IO_OK;
}
static int synic_pages(void *opaque, uint32_t vp, uint64_t old_message,
                       uint64_t old_event, uint64_t new_message, uint64_t new_event) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    assert(vp < 2 && vm->synic_message[vp] == old_message && vm->synic_event[vp] == old_event);
    if (vm->fail_synic) return vm->fail_synic;
    if ((new_message && range(vm, new_message, 4096)) || (new_event && range(vm, new_event, 4096))) return POUF_PARTITION_BAD_REGISTER;
    assert(!old_message || !new_message || old_message == new_message);
    assert(!old_event || !new_event || old_event == new_event);
    if (old_message && old_message != new_message) memcpy(vm->ram + old_message, vm->saved_message[vp], 4096);
    if (old_event && old_event != new_event) memcpy(vm->ram + old_event, vm->saved_event[vp], 4096);
    if (new_message && old_message != new_message) {
        memcpy(vm->saved_message[vp], vm->ram + new_message, 4096);
        memset(vm->ram + new_message, 0, 4096);
    }
    if (new_event && old_event != new_event) {
        memcpy(vm->saved_event[vp], vm->ram + new_event, 4096);
        memset(vm->ram + new_event, 0, 4096);
    }
    vm->synic_message[vp] = new_message;
    vm->synic_event[vp] = new_event;
    return POUF_IO_OK;
}
static int reference_clock_read(void *opaque, uint64_t *ticks) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    *ticks = (uint64_t)++vm->net_clock;
    return POUF_IO_OK;
}
static void put32(uint8_t *p, uint32_t value) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

void test_partition(void) {
    PartitionVM vm = {0};
    vm.owner = pthread_self();
    PoufPartitionOps ops = {
        .abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject,
    };
    uint8_t instance[16] = {1};
    char error[256];
    PoufPartitionOps bad = ops;
    bad.or32 = NULL;
    assert(PoufPartitionCreate(&bad, &vm, 1, instance, error, sizeof(error)) == 0);
    assert(error[0]);
    uint64_t h = PoufPartitionCreate(&ops, &vm, 1, instance, error, sizeof(error));
    assert(h != 0 && !error[0]);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0x1001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000082, 0x2001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x51, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 1, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 2, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    uint64_t value = 0;
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000083, &value, error, sizeof(error)) == 0 && value == 0x1001);

    uint8_t *call = vm.ram + 0x6000;
    put32(call, 1); put32(call + 8, 1); put32(call + 12, 40);
    put32(call + 16, 14); put32(call + 24, 3u << 16);
    put32(call + 32, 0x3000); put32(call + 40, 0x4000); put32(call + 48, 0x5000);
    uint16_t status = 0xffff;
    vm.blocked = 1;
    assert(PoufPartitionHypercall(h, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0);
    assert(get32(vm.ram + 0x1200) != 0 && get32(vm.ram + 0x1210) == 15);
    assert(vm.interrupts == 0);

    memset(call, 0, 256);
    put32(call, 1); put32(call + 8, 1); put32(call + 12, 8); put32(call + 16, 3);
    assert(PoufPartitionHypercall(h, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0);
    assert((get32(vm.ram + 0x1204) & 0x100) != 0);
    vm.blocked = 0;
    assert(PoufPartitionTick(h, 1, 1, error, sizeof(error)) == 0 && vm.interrupts == 1);
    assert(store32(&vm, 0x1200, 0) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000084, 0, error, sizeof(error)) == 0);
    assert(get32(vm.ram + 0x1210) == 1 && vm.interrupts == 2);
    assert(PoufPartitionHypercall(h, 1, 0, 0x5c, 0x100000, &status, error, sizeof(error)) == POUF_PARTITION_GUEST_MEMORY);
    uint64_t generation = 0;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) == 0 && generation == 2);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000083, &value, error, sizeof(error)) == POUF_PARTITION_STALE);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
    assert(PoufPartitionClose(h, error, sizeof(error)) != 0);
}

static int disk_open(void *opaque, void **lease, int64_t *capacity, uint32_t *readonly) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    vm->opens++;
    *lease = vm; *capacity = sizeof(vm->disk); *readonly = 0;
    return 0;
}
static int disk_read(void *lease, int64_t offset, uint8_t *data, size_t size) {
    PartitionVM *vm = lease;
    assert(pthread_equal(vm->owner, pthread_self()));
    if (offset < 0 || (uint64_t)offset > sizeof(vm->disk) || size > sizeof(vm->disk) - (size_t)offset) return -1;
    memcpy(data, vm->disk + offset, size); vm->reads++;
    return 0;
}
static int disk_write(void *lease, int64_t offset, const uint8_t *data, size_t size) {
    PartitionVM *vm = lease;
    assert(pthread_equal(vm->owner, pthread_self()));
    if (offset < 0 || (uint64_t)offset > sizeof(vm->disk) || size > sizeof(vm->disk) - (size_t)offset) return -1;
    memcpy(vm->disk + offset, data, size); vm->writes++;
    return 0;
}
static int disk_can_discard(void *lease) { return lease != NULL; }
static int disk_discard_test(void *lease, int64_t offset, int64_t length) {
    PartitionVM *vm = lease;
    if (!vm || offset < 0 || length <= 0 || offset > (int64_t)sizeof(vm->disk) || length > (int64_t)sizeof(vm->disk) - offset) return -1;
    memset(vm->disk + offset, 0, length);
    return 0;
}
static int disk_flush(void *lease) {
    PartitionVM *vm = lease;
    assert(pthread_equal(vm->owner, pthread_self()));
    return 0;
}
static int disk_close(void *lease) {
    PartitionVM *vm = lease;
    assert(pthread_equal(vm->owner, pthread_self()));
    if (vm->fail_close) return -1;
    vm->closes++;
    return 0;
}
static void put16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)value; p[1] = (uint8_t)(value >> 8);
}
static void put64(uint8_t *p, uint64_t value) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(value >> (8 * i));
}
static void post_control(PartitionVM *vm, uint64_t h, const uint8_t *payload, size_t size) {
    char error[256]; uint16_t status = 0xffff;
    uint8_t *call = vm->ram + 0x90000;
    assert(size <= 240);
    memset(call, 0, 256);
    put32(call, 1); put32(call + 8, 1); put32(call + 12, (uint32_t)size);
    memcpy(call + 16, payload, size);
    assert(PoufPartitionHypercall(h, 1, 0, 0x5c, 0x90000, &status, error, sizeof(error)) == 0 && status == 0);
}
static void drain_messages(PartitionVM *vm, uint64_t h) {
    char error[256];
	assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0);
    for (int i = 0; i < 20 && get32(vm->ram + 0xe0200); i++) {
        assert(store32(vm, 0xe0200, 0) == 0);
        assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000084, 0, error, sizeof(error)) == 0);
    }
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0);
}
static void disk_guest_packet(PartitionVM *vm, uint64_t h, uint64_t tx, const uint8_t *payload, int direct) {
    char error[256]; uint16_t status;
    uint32_t write = get32(vm->ram + 4 * 4096);
    size_t header = direct ? 48 : 16, length = header + 64;
    uint8_t *packet = vm->ram + 5 * 4096 + write;
    assert(write + length + 8 <= 4096);
    memset(packet, 0, length + 8);
    put16(packet, direct ? 9 : 6); put16(packet + 2, (uint16_t)(header / 8));
    put16(packet + 4, (uint16_t)(length / 8)); put16(packet + 6, 1);
    put64(packet + 8, tx);
    if (direct) {
        put32(packet + 20, 1); put32(packet + 24, 512); put32(packet + 28, 4096 - 128);
        put64(packet + 32, 20); put64(packet + 40, 30);
    }
    memcpy(packet + header, payload, 64);
    put64(packet + length, (uint64_t)write << 32);
    assert(store32(vm, 4 * 4096, write + (uint32_t)length + 8) == 0);
    assert(PoufPartitionHypercall(h, 1, 0, 0x1005d, 0x1002, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 1, error, sizeof(error)) == 0);
    uint32_t read = get32(vm->ram + 6 * 4096 + 4);
    assert(read != get32(vm->ram + 6 * 4096));
    uint8_t *completion = vm->ram + 7 * 4096 + read;
    assert(completion[0] == 11 && get32(completion + 16) == 1 && get32(completion + 24) == 0);
    if (direct) assert(completion[30] == 1);
    assert(store32(vm, 6 * 4096 + 4, read + 88) == 0);
}

void test_partition_disk(void) {
    PartitionVM vm = {0}; vm.owner = pthread_self();
    for (size_t i = 0; i < 512; i++) vm.disk[i] = (uint8_t)i;
    PoufPartitionOps ops = {
        .abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject,
    };
    PoufPartitionDiskOps diskops = {
        .abi_version = POUF_PARTITION_DISK_ABI_VERSION, .struct_size = sizeof(diskops),
        .open = disk_open, .read = disk_read, .write = disk_write, .flush = disk_flush, .close = disk_close,
    };
    uint8_t heartbeat[16] = {1}, diskid[16] = {2}; char error[256];
    char serial[] = "test-disk";
    PoufPartitionDiskOps bad = diskops;
    bad.close = NULL;
    assert(PoufPartitionCreateWithDisk(&ops, &vm, 1, heartbeat, &bad, &vm, diskid, serial, strlen(serial), error, sizeof(error)) == 0);
    assert(error[0] && vm.opens == 0);
    _Alignas(PoufPartitionDiskOps) unsigned char old_storage[offsetof(PoufPartitionDiskOps, discard_supported)];
    memcpy(old_storage, &diskops, sizeof old_storage);
    PoufPartitionDiskOps *old_ops = (PoufPartitionDiskOps *)(void *)old_storage;
    old_ops->abi_version = POUF_PARTITION_DISK_ABI_VERSION_1;
    old_ops->struct_size = sizeof old_storage;
    PoufPartitionDiskOps copied;
    assert(pouf_partition_disk_ops_copy(&copied, old_ops) == 0);
    assert(pouf_partition_disk_discard_supported(&copied, &vm) == 0);
    uint64_t old_handle = PoufPartitionCreateWithDisk(&ops, &vm, 1, heartbeat, old_ops, &vm, diskid, serial, strlen(serial), error, sizeof(error));
    assert(old_handle && PoufPartitionClose(old_handle, error, sizeof(error)) == 0);
    bad = diskops; bad.discard_supported = disk_can_discard;
    assert(!pouf_partition_disk_ops_valid(&bad));
    bad.discard = disk_discard_test;
    assert(pouf_partition_disk_ops_copy(&copied, &bad) == 0);
    assert(pouf_partition_disk_discard_supported(&copied, &vm) == 1);
    vm.disk[0] = 0x55;
    assert(pouf_partition_disk_discard(&copied, &vm, 0, 1) == 0 && vm.disk[0] == 0);
    assert(pouf_partition_disk_discard(&copied, &vm, sizeof(vm.disk), 1) != 0);
    char badserial[] = "bad disk";
    assert(PoufPartitionCreateWithDisk(&ops, &vm, 1, heartbeat, &diskops, &vm, diskid, badserial, strlen(badserial), error, sizeof(error)) == 0);
    assert(error[0] && vm.opens == 0);
    uint64_t h = PoufPartitionCreateWithDisk(&ops, &vm, 1, heartbeat, &diskops, &vm, diskid, serial, strlen(serial), error, sizeof(error));
    assert(h && !error[0] && vm.opens == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0xe0001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000082, 0xe1001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x51, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 1, error, sizeof(error)) == 0);
    uint8_t msg[148] = {0};
    put32(msg, 14); put32(msg + 8, 3u << 16); put32(msg + 16, 0x1000); put32(msg + 24, 0x2000); put32(msg + 32, 0x3000);
    post_control(&vm, h, msg, 40); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 3); post_control(&vm, h, msg, 8); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 8); put32(msg + 8, 2); put32(msg + 12, 100);
    put16(msg + 16, 40); put16(msg + 18, 1); put32(msg + 20, 4 * 4096);
    for (int i = 0; i < 4; i++) put64(msg + 28 + 8 * i, (uint64_t)i + 4);
    post_control(&vm, h, msg, 60); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 5); put32(msg + 8, 2); put32(msg + 12, 42); put32(msg + 16, 100); put32(msg + 24, 2);
    post_control(&vm, h, msg, sizeof(msg)); drain_messages(&vm, h);
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0);
    assert(vm.opens == 1 && vm.closes == 0);
    uint8_t packet[64];
    const uint32_t operations[] = {7, 9, 10, 8};
    for (size_t i = 0; i < sizeof(operations) / sizeof(operations[0]); i++) {
        uint32_t op = operations[i];
        memset(packet, 0, sizeof(packet)); put32(packet, op); put32(packet + 4, 1);
        if (op == 9) put16(packet + 12, 0x0602);
        disk_guest_packet(&vm, h, op, packet, 0);
    }
    memset(packet, 0, sizeof(packet)); put32(packet, 3); put32(packet + 4, 1); put16(packet + 12, 52);
    packet[20] = 10; packet[21] = 20; packet[22] = 1; put32(packet + 24, 512);
    packet[28] = 0x28; packet[36] = 1; packet[52] = 0x40;
    disk_guest_packet(&vm, h, 20, packet, 1);
    assert(vm.reads == 1 && !memcmp(vm.ram + 20 * 4096 + 4096 - 128, vm.disk, 128));
    assert(!memcmp(vm.ram + 30 * 4096, vm.disk + 128, 384));
    memset(vm.ram + 20 * 4096 + 4096 - 128, 0xa5, 128);
    memset(vm.ram + 30 * 4096, 0xa5, 384);
    packet[22] = 0; packet[28] = 0x2a; packet[52] = 0x80;
    disk_guest_packet(&vm, h, 21, packet, 1);
    assert(vm.writes == 1 && vm.disk[0] == 0xa5 && vm.disk[511] == 0xa5);
    uint64_t generation = 0;
    vm.fail_close = 1;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) != 0 && generation == 2 && vm.closes == 0);
    vm.fail_close = 0;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) == 0 && generation == 3 && vm.closes == 1);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0 && vm.closes == 1);
}

static int net_open(void *opaque, void **lease) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    vm->net_opens++; *lease = vm;
    return 0;
}
static int net_send(void *lease, const uint8_t *frame, size_t size) {
    PartitionVM *vm = lease;
    assert(pthread_equal(vm->owner, pthread_self()));
    if (vm->net_blocked) return POUF_IO_AGAIN;
    assert((size == 60 && frame[12] == 8) ||
           (size == POUF_PARTITION_MAX_FRAME && frame[12] == 0x81 && frame[13] == 0x00));
    vm->net_send_size = size;
    if (size == POUF_PARTITION_MAX_FRAME) vm->net_send_vlan = (uint16_t)frame[14] << 8 | frame[15];
    vm->net_sends++;
    return 0;
}
static int net_receive(void *lease, uint8_t *frame, size_t capacity, size_t *size) {
    PartitionVM *vm = lease;
    assert(pthread_equal(vm->owner, pthread_self()));
    vm->net_receive_capacity = capacity;
    if (!vm->net_ready) return POUF_IO_AGAIN;
    assert(capacity >= vm->net_size);
    memcpy(frame, vm->net_frame, vm->net_size); *size = vm->net_size; vm->net_ready = 0;
    return 0;
}
static int net_close(void *lease) {
    PartitionVM *vm = lease;
    assert(pthread_equal(vm->owner, pthread_self()));
    if (vm->fail_net_close) return -1;
    vm->net_closes++;
    return 0;
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}
static void net_guest_send(PartitionVM *vm, uint16_t kind, uint16_t flags, uint64_t tx,
                           const uint8_t *desc, size_t descsize, const uint8_t *data, size_t size) {
    uint32_t write = get32(vm->ram + 4 * 4096);
    size_t header = 16 + descsize, length = (header + size + 7) & ~(size_t)7;
    uint8_t *packet = vm->ram + 5 * 4096 + write;
    assert(header % 8 == 0 && write + length + 8 <= 4096);
    memset(packet, 0, length + 8);
    put16(packet, kind); put16(packet + 2, (uint16_t)(header / 8));
    put16(packet + 4, (uint16_t)(length / 8)); put16(packet + 6, flags);
    put64(packet + 8, tx);
    if (descsize) memcpy(packet + 16, desc, descsize);
    memcpy(packet + header, data, size);
    put64(packet + length, (uint64_t)write << 32);
    assert(store32(vm, 4 * 4096, write + (uint32_t)length + 8) == 0);
}
static void net_tick(PartitionVM *vm, uint64_t h) {
    char error[256]; uint16_t status;
    (void)vm;
    assert(PoufPartitionHypercall(h, 1, 0, 0x1005d, 0x1003, &status, error, sizeof(error)) == 0 && status == 0);
    int rc = PoufPartitionTick(h, 1, ++vm->net_clock, error, sizeof(error));
    if (rc != 0) fprintf(stderr, "network tick: %s\n", error);
    assert(rc == 0);
}
static uint8_t *net_guest_receive(PartitionVM *vm) {
    uint32_t read = get32(vm->ram + 6 * 4096 + 4);
    if (read == get32(vm->ram + 6 * 4096)) return NULL;
    uint8_t *packet = vm->ram + 7 * 4096 + read;
    uint32_t size = ((uint32_t)packet[4] | (uint32_t)packet[5] << 8) * 8;
    assert(size >= 16 && read + size + 8 <= 4096);
    assert(store32(vm, 6 * 4096 + 4, read + size + 8) == 0);
    return packet;
}
static void net_inband(PartitionVM *vm, uint64_t h, uint64_t tx, uint16_t flags, const uint8_t *data, size_t size) {
    net_guest_send(vm, 6, flags, tx, NULL, 0, data, size);
    net_tick(vm, h);
}
static void net_direct(PartitionVM *vm, uint64_t h, uint64_t tx, uint32_t type, const uint8_t *rndis, size_t size) {
    uint8_t desc[24] = {0}, request[16] = {0};
    assert(size <= 4096);
    memcpy(vm->ram + 50 * 4096, rndis, size);
    put32(desc + 4, 1); put32(desc + 8, (uint32_t)size); put64(desc + 16, 50);
    put32(request, 107); put32(request + 4, type); put32(request + 8, UINT32_MAX);
    net_guest_send(vm, 9, 1, tx, desc, sizeof(desc), request, sizeof(request));
    net_tick(vm, h);
}
static void net_ack(PartitionVM *vm, uint64_t h, uint64_t tx) {
    uint8_t response[8] = {0};
    put32(response, 108); put32(response + 4, 1);
    net_guest_send(vm, 11, 0, tx, NULL, 0, response, sizeof(response));
    net_tick(vm, h);
}

// Exercise KVP set and delete through the native ABI and real VMBus rings with a
// controlled guest response. The asynchronous request worker must not block
// the owner from pumping the partition.
static void run_partition_kvp_exchange(uint32_t operation, int reject) {
    PartitionVM vm = {0}; vm.owner = pthread_self();
    PoufPartitionOps ops = {.abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject};
    PoufPartitionDevices cfg = {.abi_version = POUF_PARTITION_DEVICES_ABI_VERSION,
        .struct_size = sizeof(cfg), .enable_kvp = 1};
    uint8_t heartbeat[16] = {1}; char error[256];
    uint64_t h = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &cfg, error, sizeof(error));
    assert(h && !error[0]);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0xe0001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000082, 0xe1001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x51, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 1, error, sizeof(error)) == 0);
    uint8_t msg[148] = {0};
    put32(msg, 14); put32(msg + 8, 3u << 16); put32(msg + 16, 0x1000); put32(msg + 24, 0x2000); put32(msg + 32, 0x3000);
    post_control(&vm, h, msg, 40); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 3); post_control(&vm, h, msg, 8); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 8); put32(msg + 8, 2); put32(msg + 12, 100);
    put16(msg + 16, 40); put16(msg + 18, 1); put32(msg + 20, 4 * 4096);
    for (int i = 0; i < 4; i++) put64(msg + 28 + 8 * i, (uint64_t)i + 4);
    post_control(&vm, h, msg, 60); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 5); put32(msg + 8, 2); put32(msg + 12, 42); put32(msg + 16, 100); put32(msg + 24, 2);
    post_control(&vm, h, msg, sizeof(msg)); drain_messages(&vm, h);
    uint8_t *offer = net_guest_receive(&vm);
    assert(offer && offer[0] == 6 && get64(offer + 8) == 1);
    uint8_t negotiation[48] = {0};
    put32(negotiation + 4, 36); put16(negotiation + 18, 16);
    negotiation[24] = 1; negotiation[25] = 5;
    put16(negotiation + 28, 1); put16(negotiation + 30, 1);
    put16(negotiation + 36, 3); put16(negotiation + 40, 4);
    net_guest_send(&vm, 6, 0, 1, NULL, 0, negotiation, sizeof(negotiation));
    uint16_t status = 0xffff;
    assert(PoufPartitionHypercall(h, 1, 0, 0x1005d, 0x1002, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 1, error, sizeof(error)) == 0);
    uint64_t snapshot[5] = {0};
    assert(PoufPartitionKVPSnapshot(h, 1, snapshot, error, sizeof(error)) == 0 && snapshot[1] == 1 && snapshot[2] == 1);
    uint64_t token = 0;
    char key[] = "key", value_data[] = "value";
    char *value = operation == POUF_KVP_SET ? value_data : NULL;
    size_t value_size = operation == POUF_KVP_SET ? 5 : 0;
    assert(PoufPartitionKVPBegin(h, 1, operation, key, 3, value, value_size, &token, error, sizeof(error)) == 0 && token);
    memset(key, 'x', 3); memset(value_data, 'x', 5); // begin copied both buffers
    uint8_t *request = NULL;
    struct timespec delay = {0, 1000000};
    for (int i = 0; i < 5000 && !request; i++) {
        assert(PoufPartitionTick(h, 1, 2 + i, error, sizeof(error)) == 0);
        request = net_guest_receive(&vm);
        if (!request) nanosleep(&delay, NULL);
    }
    assert(request && request[0] == 6);
    uint64_t tx = get64(request + 8);
    const uint8_t *body = request + 16;
    assert(body[28] == operation);
    if (operation == POUF_KVP_SET) {
        assert(get32(body + 36) == 8 && get32(body + 40) == 12);
        assert(!memcmp(body + 44, "k\0e\0y\0\0\0", 8));
        assert(!memcmp(body + 556, "v\0a\0l\0u\0e\0\0\0", 12));
    } else {
        assert(get32(body + 32) == 8);
        assert(!memcmp(body + 36, "k\0e\0y\0\0\0", 8));
    }
    uint8_t response[32] = {0};
    put32(response + 4, 24); put16(response + 8, 3); put16(response + 12, 2);
    put16(response + 14, 4); put16(response + 18, 2);
    if (reject) put32(response + 20, 0x80070057);
    response[24] = (uint8_t)tx; response[25] = 5; response[28] = (uint8_t)operation;
    net_guest_send(&vm, 6, 0, tx, NULL, 0, response, sizeof(response));
    assert(PoufPartitionHypercall(h, 1, 0, 0x1005d, 0x1002, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 6000, error, sizeof(error)) == 0);
    uint32_t complete = 0;
    for (int i = 0; i < 5000 && !complete; i++) {
        int rc = PoufPartitionKVPPoll(h, token, &complete, error, sizeof(error));
        if (complete && reject) {
            assert(rc != 0 && strstr(error, "80070057"));
        } else {
            assert(rc == 0);
        }
        if (!complete) nanosleep(&delay, NULL);
    }
    assert(complete);
    assert(PoufPartitionKVPSnapshot(h, 1, snapshot, error, sizeof(error)) == 0 && snapshot[3] == 1 && snapshot[4] == 1);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
}

void test_partition_kvp_exchange(void) {
    run_partition_kvp_exchange(POUF_KVP_SET, 0);
    run_partition_kvp_exchange(POUF_KVP_SET, 1);
    run_partition_kvp_exchange(POUF_KVP_DELETE, 0);
    run_partition_kvp_exchange(POUF_KVP_DELETE, 1);
}

static void run_partition_network(uint32_t network_version) {
    PartitionVM vm = {0}; vm.owner = pthread_self();
    PoufPartitionOps ops = {
        .abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject,
    };
    PoufPartitionDiskOps diskops = {
        .abi_version = POUF_PARTITION_DISK_ABI_VERSION, .struct_size = sizeof(diskops),
        .open = disk_open, .read = disk_read, .write = disk_write, .flush = disk_flush, .close = disk_close,
    };
    PoufPartitionNetOps netops = {
        .abi_version = network_version, .struct_size = sizeof(netops),
        .open = net_open, .send = net_send, .receive = net_receive, .close = net_close,
    };
    char serial[] = "test-disk", error[256]; uint8_t heartbeat[16] = {1};
    PoufPartitionDevices cfg = {
        .abi_version = POUF_PARTITION_DEVICES_ABI_VERSION, .struct_size = sizeof(cfg),
        .disk_ops = &diskops, .disk_opaque = &vm, .disk_id = {2},
        .disk_serial = serial, .disk_serial_size = sizeof(serial) - 1,
        .net_ops = &netops, .net_opaque = &vm, .net_id = {3}, .mac = {2, 0, 0, 0, 0, 1},
    };
    PoufPartitionDevices bad = cfg; bad.abi_version++;
    assert(PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &bad, error, sizeof(error)) == 0);
    assert(error[0]);
    PoufPartitionNetOps badnet = netops;
    badnet.abi_version = POUF_PARTITION_NET_ABI_VERSION + 1;
    bad = cfg; bad.net_ops = &badnet;
    assert(PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &bad, error, sizeof(error)) == 0);
    _Alignas(PoufPartitionDevices) unsigned char legacy_storage[offsetof(PoufPartitionDevices, optical_ops)];
    memcpy(legacy_storage, &cfg, sizeof legacy_storage);
    PoufPartitionDevices *legacy = (PoufPartitionDevices *)(void *)legacy_storage;
    legacy->abi_version = POUF_PARTITION_DEVICES_ABI_VERSION_1;
    legacy->struct_size = sizeof legacy_storage;
    uint64_t legacy_handle = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, legacy, error, sizeof(error));
    assert(legacy_handle && !error[0]);
    assert(PoufPartitionClose(legacy_handle, error, sizeof(error)) == 0);
    _Alignas(PoufPartitionDevices) unsigned char version2_storage[offsetof(PoufPartitionDevices, enable_kvp)];
    memcpy(version2_storage, &cfg, sizeof version2_storage);
    PoufPartitionDevices *version2 = (PoufPartitionDevices *)(void *)version2_storage;
    version2->abi_version = POUF_PARTITION_DEVICES_ABI_VERSION_2;
    version2->struct_size = sizeof version2_storage;
    uint64_t version2_handle = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, version2, error, sizeof(error));
    assert(version2_handle && !error[0]);
    assert(PoufPartitionClose(version2_handle, error, sizeof(error)) == 0);
    _Alignas(PoufPartitionDevices) unsigned char version3_storage[offsetof(PoufPartitionDevices, resource_ops)];
    memcpy(version3_storage, &cfg, sizeof version3_storage);
    PoufPartitionDevices *version3 = (PoufPartitionDevices *)(void *)version3_storage;
    version3->abi_version = POUF_PARTITION_DEVICES_ABI_VERSION_3;
    version3->struct_size = sizeof version3_storage;
    version3->enable_kvp = 1;
    uint64_t version3_handle = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, version3, error, sizeof(error));
    uint64_t version3_snapshot[5] = {0};
    assert(version3_handle && !error[0]);
    assert(PoufPartitionKVPSnapshot(version3_handle, 1, version3_snapshot, error, sizeof(error)) == 0);
    assert(PoufPartitionClose(version3_handle, error, sizeof(error)) == 0);
    PoufPartitionDevices kvp_config = cfg;
    kvp_config.enable_kvp = 2;
    assert(PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &kvp_config, error, sizeof(error)) == 0);
    kvp_config.enable_kvp = 1;
    kvp_config.reserved = 1;
    assert(PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &kvp_config, error, sizeof(error)) == 0);
    kvp_config.reserved = 0;
    uint64_t kvp_handle = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &kvp_config, error, sizeof(error));
    assert(kvp_handle && !error[0]);
    uint64_t kvp_snapshot[5] = {42, 42, 42, 42, 42};
    assert(PoufPartitionKVPSnapshot(kvp_handle, 2, kvp_snapshot, error, sizeof(error)) == POUF_PARTITION_STALE);
    assert(kvp_snapshot[0] == 42 && kvp_snapshot[4] == 42);
    assert(PoufPartitionKVPSnapshot(kvp_handle, 1, kvp_snapshot, error, sizeof(error)) == 0);
    assert(kvp_snapshot[0] == 0 && kvp_snapshot[1] == 0 && kvp_snapshot[2] == 0 && kvp_snapshot[3] == 0 && kvp_snapshot[4] == 0);
    uint64_t token = 99;
    assert(PoufPartitionKVPBegin(kvp_handle, 2, POUF_KVP_SET, "key", 3, "value", 5, &token, error, sizeof(error)) == POUF_PARTITION_STALE && token == 99);
    assert(PoufPartitionKVPBegin(kvp_handle, 1, POUF_KVP_SET, "", 0, "value", 5, &token, error, sizeof(error)) != 0 && token == 99);
    assert(PoufPartitionKVPBegin(kvp_handle, 1, POUF_KVP_DELETE, "key", 3, "value", 5, &token, error, sizeof(error)) != 0 && token == 99);
    char invalid_utf8[] = {(char)0xff};
    assert(PoufPartitionKVPBegin(kvp_handle, 1, POUF_KVP_SET, invalid_utf8, 1, "", 0, &token, error, sizeof(error)) != 0 && token == 99);
    assert(PoufPartitionKVPBegin(kvp_handle, 1, POUF_KVP_SET, "key", 3, "value", 5, &token, error, sizeof(error)) == 0 && token != 0);
    uint64_t first_token = token;
    assert(PoufPartitionKVPBegin(kvp_handle, 1, POUF_KVP_SET, "key", 3, "value", 5, &token, error, sizeof(error)) != 0 && token == first_token);
    uint32_t complete = 99;
    assert(PoufPartitionKVPPoll(kvp_handle, first_token + 1, &complete, error, sizeof(error)) != 0 && complete == 99);
    assert(PoufPartitionKVPPoll(kvp_handle, first_token, &complete, error, sizeof(error)) == 0 && complete == 0);
    assert(PoufPartitionKVPCancel(kvp_handle, first_token, error, sizeof(error)) == 0);
    assert(PoufPartitionKVPCancel(kvp_handle, first_token, error, sizeof(error)) != 0);
    assert(PoufPartitionKVPBegin(kvp_handle, 1, POUF_KVP_DELETE, "key", 3, NULL, 0, &token, error, sizeof(error)) == 0 && token > first_token);
    uint64_t new_generation = 0;
    assert(PoufPartitionReset(kvp_handle, &new_generation, error, sizeof(error)) == 0 && new_generation == 2);
    complete = 99;
    assert(PoufPartitionKVPPoll(kvp_handle, token, &complete, error, sizeof(error)) != 0 && complete == 99);
    assert(PoufPartitionKVPBegin(kvp_handle, 2, POUF_KVP_SET, "key", 3, "value", 5, &token, error, sizeof(error)) == 0);
    assert(PoufPartitionClose(kvp_handle, error, sizeof(error)) == 0);
    PoufPartitionDevices optical = cfg;
    optical.optical_ops = &diskops; optical.optical_opaque = &vm;
    optical.optical_serial = serial; optical.optical_serial_size = sizeof(serial) - 1;
    assert(PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &optical, error, sizeof(error)) == 0);
    optical.optical_id[0] = 4;
    uint64_t optical_handle = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &optical, error, sizeof(error));
    assert(optical_handle && !error[0]);
    assert(PoufPartitionClose(optical_handle, error, sizeof(error)) == 0);
    PoufPartitionDevices resource = cfg;
    resource.resource_ops = &diskops; resource.resource_opaque = &vm;
    resource.resource_serial = serial; resource.resource_serial_size = sizeof(serial) - 1;
    assert(PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &resource, error, sizeof(error)) == 0);
    resource.resource_id[0] = 4;
    uint64_t resource_handle = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &resource, error, sizeof(error));
    assert(resource_handle && !error[0]);
    assert(PoufPartitionClose(resource_handle, error, sizeof(error)) == 0);
    resource.disk_ops = NULL;
    uint64_t resource_only_handle = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &resource, error, sizeof(error));
    assert(resource_only_handle && !error[0]);
    assert(PoufPartitionClose(resource_only_handle, error, sizeof(error)) == 0);
    uint64_t h = PoufPartitionCreateWithDevices(&ops, &vm, 1, heartbeat, &cfg, error, sizeof(error));
    assert(h && !error[0] && vm.net_opens == 0 && vm.opens == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0xe0001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000082, 0xe1001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x51, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 1, error, sizeof(error)) == 0);
    uint8_t msg[148] = {0};
    put32(msg, 14); put32(msg + 8, 3u << 16); put32(msg + 16, 0x1000); put32(msg + 24, 0x2000); put32(msg + 32, 0x3000);
    post_control(&vm, h, msg, 40); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 3); post_control(&vm, h, msg, 8); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 8); put32(msg + 8, 3); put32(msg + 12, 100);
    put16(msg + 16, 40); put16(msg + 18, 1); put32(msg + 20, 4 * 4096);
    for (int i = 0; i < 4; i++) put64(msg + 28 + 8 * i, (uint64_t)i + 4);
    post_control(&vm, h, msg, 60); drain_messages(&vm, h);
    memset(msg, 0, sizeof(msg)); put32(msg, 5); put32(msg + 8, 3); put32(msg + 12, 42); put32(msg + 16, 100); put32(msg + 24, 2);
    post_control(&vm, h, msg, sizeof(msg)); drain_messages(&vm, h);
    assert(vm.net_opens == 1 && vm.opens == 0);
    assert(vm.net_receive_capacity == (network_version == POUF_PARTITION_NET_ABI_VERSION_1 ?
        POUF_PARTITION_MAX_FRAME_V1 : POUF_PARTITION_MAX_FRAME));
    memset(msg, 0, sizeof(msg)); put32(msg, 8); put32(msg + 8, 3); put32(msg + 12, 101);
    put16(msg + 16, 24); put16(msg + 18, 1); put32(msg + 20, 2 * 4096); put64(msg + 28, 20); put64(msg + 36, 21);
    post_control(&vm, h, msg, 44); drain_messages(&vm, h);

    uint8_t nvsp[16] = {0}; put32(nvsp, 1); put32(nvsp + 4, 2); put32(nvsp + 8, 2);
    net_inband(&vm, h, 1, 1, nvsp, 12);
    uint8_t *p = net_guest_receive(&vm); assert(p && p[0] == 11 && get32(p + 16) == 2);
    memset(nvsp, 0, sizeof(nvsp)); put32(nvsp, 100); put32(nvsp + 4, 6); put32(nvsp + 8, 1);
    net_inband(&vm, h, 2, 0, nvsp, 12);
    memset(nvsp, 0, sizeof(nvsp)); put32(nvsp, 101); put32(nvsp + 4, 101); put16(nvsp + 8, 0xcafe);
    net_inband(&vm, h, 3, 1, nvsp, 12);
    p = net_guest_receive(&vm); assert(p && p[0] == 11 && get32(p + 16) == 102);

    uint8_t rndis[104] = {0}; put32(rndis, 2); put32(rndis + 4, 24); put32(rndis + 8, 42);
    put32(rndis + 12, 1); put32(rndis + 20, 2048);
    net_direct(&vm, h, 4, 1, rndis, 24);
    p = net_guest_receive(&vm); assert(p && p[0] == 11 && get32(p + 16) == 108);
    p = net_guest_receive(&vm); assert(p && p[0] == 7); net_ack(&vm, h, get64(p + 8));
    memset(rndis, 0, sizeof(rndis)); put32(rndis, 5); put32(rndis + 4, 32); put32(rndis + 8, 7);
    put32(rndis + 12, 0x0001010e); put32(rndis + 16, 4); put32(rndis + 20, 20); put32(rndis + 28, 9);
    net_direct(&vm, h, 5, 1, rndis, 32);
    p = net_guest_receive(&vm); assert(p && p[0] == 11 && get32(p + 16) == 108);
    p = net_guest_receive(&vm); assert(p && p[0] == 7); net_ack(&vm, h, get64(p + 8));

    memset(rndis, 0, sizeof(rndis)); put32(rndis, 1); put32(rndis + 4, sizeof(rndis));
    put32(rndis + 8, 36); put32(rndis + 12, 60); rndis[44] = 2; rndis[56] = 8;
    vm.net_blocked = 1;
    net_direct(&vm, h, 6, 0, rndis, sizeof(rndis));
    assert(vm.net_sends == 0 && net_guest_receive(&vm) == NULL);
    vm.net_blocked = 0;
    assert(PoufPartitionTick(h, 1, ++vm.net_clock, error, sizeof(error)) == 0 && vm.net_sends == 1);
    p = net_guest_receive(&vm); assert(p && p[0] == 11 && get32(p + 16) == 108);
    memset(vm.net_frame, 0, 60); vm.net_frame[0] = 2; vm.net_frame[5] = 1; vm.net_frame[12] = 8;
    vm.net_size = 60; vm.net_ready = 1;
    assert(PoufPartitionTick(h, 1, ++vm.net_clock, error, sizeof(error)) == 0);
    p = net_guest_receive(&vm); assert(p && p[0] == 7 && get32(p + 32) == 107);
    uint32_t offset = get32(p + 28); assert(get32(vm.ram + 20 * 4096 + offset) == 1);
    assert(!memcmp(vm.ram + 20 * 4096 + offset + 44, vm.net_frame, 60));
    net_ack(&vm, h, get64(p + 8));
    if (network_version == POUF_PARTITION_NET_ABI_VERSION) {
        uint8_t tagged[44 + POUF_PARTITION_MAX_FRAME] = {0};
        put32(tagged, 1); put32(tagged + 4, sizeof(tagged));
        put32(tagged + 8, 36); put32(tagged + 12, POUF_PARTITION_MAX_FRAME);
        tagged[44] = 2; tagged[44 + 12] = 0x81; tagged[44 + 13] = 0x00;
        net_direct(&vm, h, 7, 0, tagged, sizeof(tagged));
        assert(vm.net_sends == 2 && vm.net_send_size == POUF_PARTITION_MAX_FRAME);
        p = net_guest_receive(&vm); assert(p && p[0] == 11 && get32(p + 16) == 108);

        uint8_t vlan_info[44 + 16 + POUF_PARTITION_MAX_FRAME_V1] = {0};
        put32(vlan_info, 1); put32(vlan_info + 4, sizeof(vlan_info));
        put32(vlan_info + 8, 52); put32(vlan_info + 12, POUF_PARTITION_MAX_FRAME_V1);
        put32(vlan_info + 28, 36); put32(vlan_info + 32, 16);
        put32(vlan_info + 44, 16); put32(vlan_info + 48, 6);
        put32(vlan_info + 52, 12); put32(vlan_info + 56, 42 << 4);
        vlan_info[60] = 2; vlan_info[72] = 8;
        net_direct(&vm, h, 8, 0, vlan_info, sizeof(vlan_info));
        assert(vm.net_sends == 3 && vm.net_send_size == POUF_PARTITION_MAX_FRAME && vm.net_send_vlan == 42);
        p = net_guest_receive(&vm); assert(p && p[0] == 11 && get32(p + 16) == 108);

        memset(vm.net_frame, 0, sizeof(vm.net_frame));
        vm.net_frame[0] = 2; vm.net_frame[5] = 1; vm.net_frame[12] = 0x81;
        vm.net_size = sizeof(vm.net_frame); vm.net_ready = 1;
        assert(PoufPartitionTick(h, 1, ++vm.net_clock, error, sizeof(error)) == 0);
        p = net_guest_receive(&vm); assert(p && p[0] == 7 && get32(p + 32) == 107);
        offset = get32(p + 28);
        assert(get32(vm.ram + 20 * 4096 + offset + 12) == POUF_PARTITION_MAX_FRAME);
        assert(!memcmp(vm.ram + 20 * 4096 + offset + 44, vm.net_frame, sizeof(vm.net_frame)));
        net_ack(&vm, h, get64(p + 8));
    } else {
        // A version-1 backend must never be called with a larger frame.
        uint8_t tagged[44 + POUF_PARTITION_MAX_FRAME] = {0};
        uint8_t desc[24] = {0}, request[16] = {0};
        put32(tagged, 1); put32(tagged + 4, sizeof(tagged));
        put32(tagged + 8, 36); put32(tagged + 12, POUF_PARTITION_MAX_FRAME);
        tagged[44] = 2; tagged[56] = 0x81;
        memcpy(vm.ram + 50 * 4096, tagged, sizeof(tagged));
        put32(desc + 4, 1); put32(desc + 8, sizeof(tagged)); put64(desc + 16, 50);
        put32(request, 107); put32(request + 8, UINT32_MAX);
        net_guest_send(&vm, 9, 1, 9, desc, sizeof(desc), request, sizeof(request));
        uint16_t status = 0xffff;
        assert(PoufPartitionHypercall(h, 1, 0, 0x1005d, 0x1003, &status, error, sizeof(error)) == 0 && status == 0);
        assert(PoufPartitionTick(h, 1, ++vm.net_clock, error, sizeof(error)) != 0);
        assert(vm.net_sends == 1 && vm.net_send_size == 60);
    }
    uint64_t generation;
    vm.fail_net_close = 1;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) != 0 && generation == 2 && vm.net_closes == 0);
    vm.fail_net_close = 0;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) == 0 && generation == 3);
    assert(vm.net_closes == 1 && vm.closes == 0);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0 && vm.net_closes == 1);
}

void test_partition_network(void) {
    run_partition_network(POUF_PARTITION_NET_ABI_VERSION_1);
    run_partition_network(POUF_PARTITION_NET_ABI_VERSION);
}

static int validate_overlay(void *opaque, uint64_t gpa) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    return gpa < sizeof(vm->ram) && !(gpa & 4095) ? 0 : POUF_PARTITION_BAD_REGISTER;
}
static int hypercall_overlay(void *opaque, int old_enabled, uint64_t old_gpa, int new_enabled, uint64_t new_gpa) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    assert(old_enabled == vm->hc_active && (!old_enabled || old_gpa == vm->hc_page));
    if (vm->fail_overlay) return -1;
    vm->hc_active = new_enabled; vm->hc_page = new_gpa;
    return 0;
}
static int assist_overlay(void *opaque, uint32_t vp, int old_enabled, uint64_t old_gpa, int new_enabled, uint64_t new_gpa) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()) && vp < 2);
    assert(old_enabled == vm->assist_active[vp] && (!old_enabled || old_gpa == vm->assist_page[vp]));
    if (vm->fail_overlay) return -1;
    vm->assist_active[vp] = new_enabled; vm->assist_page[vp] = new_gpa;
    return 0;
}
void test_partition_x64(void) {
    PartitionVM vm = {0}; vm.owner = pthread_self();
    PoufPartitionOps ops = {
        .abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject,
    };
    PoufPartitionDevices cfg = {.abi_version = POUF_PARTITION_DEVICES_ABI_VERSION, .struct_size = sizeof(cfg)};
    PoufPartitionX64Ops cpu = {
        .abi_version = POUF_PARTITION_X64_ABI_VERSION, .struct_size = sizeof(cpu),
        .validate_page = validate_overlay, .hypercall_overlay = hypercall_overlay, .assist_overlay = assist_overlay,
    };
    uint8_t heartbeat[16] = {1}; char error[256]; uint16_t status = 0xffff; uint64_t value = 0;
    PoufPartitionX64Ops bad = cpu; bad.assist_overlay = NULL;
    assert(PoufPartitionCreateWithX64(&ops, &vm, 2, heartbeat, &cfg, &bad, &vm, error, sizeof(error)) == 0);
    assert(error[0]);
    uint64_t h = PoufPartitionCreateWithX64(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, error, sizeof(error));
    assert(h && !error[0]);
    uint64_t heartbeat_state[4] = {9, 9, 9, 9};
    assert(PoufPartitionHeartbeatSnapshot(h, 2, heartbeat_state, error, sizeof(error)) == POUF_PARTITION_STALE);
    assert(heartbeat_state[0] == 9 && heartbeat_state[3] == 9);
    assert(PoufPartitionHeartbeatSnapshot(h, 1, heartbeat_state, error, sizeof(error)) == 0);
    assert(heartbeat_state[0] == 0 && heartbeat_state[1] == 0 && heartbeat_state[2] == 0 && heartbeat_state[3] == 0);
    assert(PoufPartitionExecuteX64(h, 1, 0, 1, 0, 0x1005d, 0x1001, &status, error, sizeof(error)) == POUF_PARTITION_BAD_INSTRUCTION);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000001, 0x8001, error, sizeof(error)) == 0 && !vm.hc_active);
    assert(PoufPartitionReadMSR(h, 1, 1, 0x40000001, &value, error, sizeof(error)) == 0 && value == 0x8000);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000000, 1, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000001, 0x8001, error, sizeof(error)) == 0);
    assert(vm.hc_active && vm.hc_page == 0x8000);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000073, 0x8001, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionWriteMSR(h, 1, 1, 0x40000073, 0xa001, error, sizeof(error)) == 0);
    assert(vm.assist_active[1] && vm.assist_page[1] == 0xa000);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000073, &value, error, sizeof(error)) == 0 && value == 0);
    assert(PoufPartitionReadMSR(h, 1, 1, 0x40000073, &value, error, sizeof(error)) == 0 && value == 0xa001);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0xa001, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000073, 0x100001, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionExecuteX64(h, 1, 0, 1, 3, 0x1005d, 0x1001, &status, error, sizeof(error)) == POUF_PARTITION_BAD_INSTRUCTION);
    assert(PoufPartitionExecuteX64(h, 1, 0, 1, 0, 0x1005d, 0x1001, &status, error, sizeof(error)) == 0 && status == 18);
    uint64_t regs32[4] = {0x1005d, 0, 0x1001, 0};
    assert(PoufPartitionExecuteX86Registers(h, 1, 0, 1, 0, 0, regs32, error, sizeof(error)) == 0);
    assert(regs32[0] == 18 && regs32[1] == 0 && regs32[2] == 0x1001 && regs32[3] == 0);
    uint64_t regs64[4] = {0xdead, 0xbeef, 0x1005d, 0x1001};
    assert(PoufPartitionExecuteX86Registers(h, 1, 0, 1, 0, 1, regs64, error, sizeof(error)) == 0);
    assert(regs64[0] == 18 && regs64[1] == 0xbeef && regs64[2] == 0x1005d && regs64[3] == 0x1001);
    uint64_t denied[4] = {0x1005d, 0, 0x1001, 0};
    assert(PoufPartitionExecuteX86Registers(h, 1, 0, 1, 3, 0, denied, error, sizeof(error)) == POUF_PARTITION_BAD_INSTRUCTION);
    assert(denied[0] == 0x1005d && denied[1] == 0 && denied[2] == 0x1001 && denied[3] == 0);
    assert(PoufPartitionExecuteX86Registers(h, 1, 0, 1, 0, 2, denied, error, sizeof(error)) != 0);
    assert(denied[0] == 0x1005d && denied[2] == 0x1001);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0x1001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000082, 0x2001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x51, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 1, error, sizeof(error)) == 0);
    uint8_t *call = vm.ram + 0x6000;
    put32(call, 1); put32(call + 8, 1); put32(call + 12, 40);
    put32(call + 16, 14); put32(call + 24, 3u << 16);
    put32(call + 32, 0x3000); put32(call + 40, 0x4000); put32(call + 48, 0x5000);
    assert(PoufPartitionExecuteX64(h, 1, 0, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 1, error, sizeof(error)) == 0);
    assert(get32(vm.ram + 0x1210) == 15 && vm.interrupts == 1);
    const char *guard = getenv("POUF_REJECT_GPADL_OVERLAY_ALIASES");
    if (guard && strcmp(guard, "1") == 0) {
        // Exercise the native opt-in in both directions: an existing
        // hypercall overlay cannot become a GPADL, and a registered GPADL
        // cannot become the new hypercall overlay.
        memset(call, 0, 256);
        put32(call, 1); put32(call + 8, 1); put32(call + 12, 8); put32(call + 16, 3);
        assert(PoufPartitionExecuteX64(h, 1, 0, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 0);
        memset(call, 0, 256);
        put32(call, 1); put32(call + 8, 1); put32(call + 12, 36);
        put32(call + 16, 8); put32(call + 24, 1); put32(call + 28, 100);
        put32(call + 32, 0x00010010); put32(call + 36, 4096); put32(call + 44, 8);
        assert(PoufPartitionExecuteX64(h, 1, 0, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 5);
        put32(call + 44, 12);
        assert(PoufPartitionExecuteX64(h, 1, 0, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 0);
        assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000001, 0xc001, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
        assert(vm.hc_active && vm.hc_page == 0x8000);
    }
    vm.fail_overlay = 1;
    uint64_t generation = 0;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) != 0 && generation == 1);
    assert(vm.hc_active && vm.assist_active[1]);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000000, &value, error, sizeof(error)) != 0);
    vm.fail_overlay = 0;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) == 0 && generation == 2);
    assert(!vm.hc_active && !vm.assist_active[1]);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);

    memset(&vm, 0, sizeof(vm)); vm.owner = pthread_self();
    PoufPartitionAutoEOIOps auto_ops = {
        .abi_version = POUF_PARTITION_AUTO_EOI_ABI_VERSION,
        .struct_size = sizeof(auto_ops), .inject = inject_auto_eoi,
    };
    PoufPartitionAutoEOIOps invalid_auto = auto_ops; invalid_auto.inject = NULL;
    assert(PoufPartitionCreateWithX64AutoEOI(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, &invalid_auto, &vm, error, sizeof(error)) == 0);
    assert(error[0]);
    h = PoufPartitionCreateWithX64(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, error, sizeof(error));
    assert(h);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x20051, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);

    h = PoufPartitionCreateWithX64AutoEOI(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, &auto_ops, &vm, error, sizeof(error));
    assert(h && !error[0]);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0x1001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x20051, error, sizeof(error)) == 0);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000092, &value, error, sizeof(error)) == 0 && value == 0x20051);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 1, error, sizeof(error)) == 0);
    call = vm.ram + 0x6000;
    put32(call, 1); put32(call + 8, 1); put32(call + 12, 40);
    put32(call + 16, 14); put32(call + 24, 3u << 16);
    put32(call + 32, 0x3000); put32(call + 40, 0x4000); put32(call + 48, 0x5000);
    vm.blocked = 1;
    assert(PoufPartitionHypercall(h, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0 && vm.auto_interrupts == 0);
    vm.blocked = 0;
    assert(PoufPartitionTick(h, 1, 1, error, sizeof(error)) == 0 && vm.auto_interrupts == 1 && vm.interrupts == 0);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000020, &value, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);

    PoufPartitionReferenceClockOps clock = {
        .abi_version = POUF_PARTITION_REFERENCE_CLOCK_ABI_VERSION,
        .struct_size = sizeof(clock), .read = reference_clock_read,
    };
    PoufPartitionReferenceClockOps bad_clock = clock; bad_clock.read = NULL;
    assert(PoufPartitionCreateWithX64Clock(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, &auto_ops, &vm, &bad_clock, &vm, error, sizeof(error)) == 0);
    assert(error[0]);
    h = PoufPartitionCreateWithX64Clock(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, &auto_ops, &vm, &clock, &vm, error, sizeof(error));
    assert(h && !error[0]);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000020, &value, error, sizeof(error)) == 0 && value == 1);
    assert(PoufPartitionReadMSR(h, 1, 1, 0x40000020, &value, error, sizeof(error)) == 0 && value == 2);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000020, 123, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) == 0 && generation == 2);
    assert(PoufPartitionReadMSR(h, 2, 0, 0x40000020, &value, error, sizeof(error)) == 0 && value == 3);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
    h = PoufPartitionCreateWithX64Clock(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, NULL, NULL, &clock, &vm, error, sizeof(error));
    assert(h && !error[0]);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000020, &value, error, sizeof(error)) == 0 && value == 4);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x20051, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x400000b0, &value, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    uint64_t absent_due = 123;
    uint32_t absent_armed = 9;
    assert(PoufPartitionTimerDeadline(h, 1, &absent_due, &absent_armed, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(absent_due == 123 && absent_armed == 9);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);

    memset(&vm, 0, sizeof(vm)); vm.owner = pthread_self();
    h = PoufPartitionCreateWithX64Timers(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, NULL, NULL, &clock, &vm, error, sizeof(error));
    assert(h && !error[0]);
    uint64_t due = 123;
    uint32_t armed = 9;
    assert(PoufPartitionTimerDeadline(h, 1, &due, &armed, error, sizeof(error)) == 0 && due == 0 && armed == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0x1001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x51, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 1, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x400000b0, 0x20008, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x400000b1, 2, error, sizeof(error)) == 0);
    assert(PoufPartitionTimerDeadline(h, 1, &due, &armed, error, sizeof(error)) == 0 && due == 2 && armed == 1);
    assert(PoufPartitionTimerDeadline(h, 1, NULL, &armed, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionTick(h, 1, 1, error, sizeof(error)) == 0 && get32(vm.ram + 0x1200) == 0);
    assert(PoufPartitionTick(h, 1, 2, error, sizeof(error)) == 0 && get32(vm.ram + 0x1200) == 0x80000010u);
    assert(get32(vm.ram + 0x1204) == 24 && get64(vm.ram + 0x1218) == 2 && vm.interrupts == 1);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x400000b0, &value, error, sizeof(error)) == 0 && (value & 1) == 0);
    assert(PoufPartitionTimerDeadline(h, 1, &due, &armed, error, sizeof(error)) == 0 && due == 0 && armed == 0);
    /* Direct timer uses the regular interrupt callback and retries backpressure. */
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x400000b2, 0x1518, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x400000b3, 4, error, sizeof(error)) == 0);
    vm.blocked = 1;
    assert(PoufPartitionTick(h, 1, 3, error, sizeof(error)) == 0 && vm.interrupts == 1);
    assert(PoufPartitionTick(h, 1, 4, error, sizeof(error)) == 0 && vm.interrupts == 1);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x400000b2, &value, error, sizeof(error)) == 0 && (value & 1) == 0);
    vm.blocked = 0;
    assert(PoufPartitionTick(h, 1, 5, error, sizeof(error)) == 0 && vm.interrupts == 2);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x400000b2, &value, error, sizeof(error)) == 0 && (value & 1) == 0);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);

    memset(&vm, 0, sizeof(vm)); vm.owner = pthread_self();
    PoufPartitionSynICOverlayOps pages = {
        .abi_version = POUF_PARTITION_SYNIC_OVERLAY_ABI_VERSION,
        .struct_size = sizeof(pages), .set_pages = synic_pages,
    };
    PoufPartitionSynICOverlayOps invalid_pages = pages; invalid_pages.set_pages = NULL;
    assert(PoufPartitionCreateWithX64SynIC(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, &auto_ops, &vm, &clock, &vm, 1, &invalid_pages, &vm, error, sizeof(error)) == 0);
    assert(PoufPartitionCreateWithX64SynIC(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, NULL, NULL, NULL, NULL, 1, &pages, &vm, error, sizeof(error)) == 0);
    assert(PoufPartitionCreateWithX64SynIC(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, NULL, NULL, &clock, &vm, 2, &pages, &vm, error, sizeof(error)) == 0);
    h = PoufPartitionCreateWithX64SynIC(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, &auto_ops, &vm, &clock, &vm, 1, &pages, &vm, error, sizeof(error));
    assert(h && !error[0]);
    uint32_t cpuid[4] = {0};
    assert(PoufPartitionX64CPUID(h, 1, 1, 0x40000000, cpuid, error, sizeof(error)) == 0);
    assert(cpuid[0] == 0x40000005 && cpuid[1] == 0x7263694d && cpuid[2] == 0x666f736f && cpuid[3] == 0x76482074);
    assert(PoufPartitionX64CPUID(h, 1, 0, 0x40000003, cpuid, error, sizeof(error)) == 0);
    assert(cpuid[0] == 0x66 && cpuid[1] == 0x30 && cpuid[2] == 0 && cpuid[3] == 0);
    assert(PoufPartitionX64CPUID(h, 1, 0, 0x40000005, cpuid, error, sizeof(error)) == 0 && cpuid[0] == 2);
    assert(PoufPartitionX64CPUID(h, 1, 2, 0x40000000, cpuid, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER && cpuid[0] == 2);
    vm.ram[0x1000] = 0xa1; vm.ram[0x2000] = 0xb2;
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0x1001, error, sizeof(error)) == 0);
    vm.fail_synic = POUF_PARTITION_BAD_REGISTER;
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000082, 0x2001, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000082, &value, error, sizeof(error)) == 0 && value == 0);
    assert(vm.synic_event[0] == 0 && vm.ram[0x2000] == 0xb2);
    vm.fail_synic = 0;
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000082, 0x2001, error, sizeof(error)) == 0);
    assert(vm.synic_message[0] == 0x1000 && vm.synic_event[0] == 0x2000 && vm.ram[0x1000] == 0 && vm.ram[0x2000] == 0);
    vm.ram[0x1000] = 0x44; vm.ram[0x2000] = 0x55;
    vm.fail_synic = -1;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) != 0 && generation == 1);
    assert(vm.synic_message[0] == 0x1000 && vm.synic_event[0] == 0x2000 && vm.ram[0x1000] == 0x44 && vm.ram[0x2000] == 0x55);
    vm.fail_synic = 0;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) == 0 && generation == 2);
    assert(!vm.synic_message[0] && !vm.synic_event[0] && vm.ram[0x1000] == 0xa1 && vm.ram[0x2000] == 0xb2);
    assert(PoufPartitionWriteMSR(h, 2, 1, 0x40000083, 0x1001, error, sizeof(error)) == 0);
    assert(vm.synic_message[1] == 0x1000 && vm.ram[0x1000] == 0);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
    assert(vm.synic_message[1] == 0 && vm.ram[0x1000] == 0xa1);
    h = PoufPartitionCreateWithX64SynIC(&ops, &vm, 2, heartbeat, &cfg, &cpu, &vm, NULL, NULL, NULL, NULL, 0, &pages, &vm, error, sizeof(error));
    assert(h && !error[0]);
    cpuid[0] = 0x12345678;
    assert(PoufPartitionX64CPUID(h, 1, 0, 0x40000000, cpuid, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER && cpuid[0] == 0x12345678);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x20051, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000020, &value, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x400000b0, &value, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0x1001, error, sizeof(error)) == 0);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0 && vm.ram[0x1000] == 0xa1);
}

static int lazy_available(void *opaque, uint32_t vp, uint32_t *available) {
    assert(vp == 0);
    *available = *(uint32_t *)opaque;
    return POUF_IO_OK;
}

void test_partition_lazy_timer(void) {
    PartitionVM vm = {0}; vm.owner = pthread_self();
    PoufPartitionOps ops = {.abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject};
    PoufPartitionDevices cfg = {.abi_version = POUF_PARTITION_DEVICES_ABI_VERSION, .struct_size = sizeof(cfg)};
    PoufPartitionX64Ops cpu = {.abi_version = POUF_PARTITION_X64_ABI_VERSION, .struct_size = sizeof(cpu),
        .validate_page = validate_overlay, .hypercall_overlay = hypercall_overlay, .assist_overlay = assist_overlay};
    PoufPartitionAutoEOIOps auto_ops = {.abi_version = POUF_PARTITION_AUTO_EOI_ABI_VERSION,
        .struct_size = sizeof(auto_ops), .inject = inject_auto_eoi};
    PoufPartitionReferenceClockOps clock = {.abi_version = POUF_PARTITION_REFERENCE_CLOCK_ABI_VERSION,
        .struct_size = sizeof(clock), .read = reference_clock_read};
    PoufPartitionSynICOverlayOps pages = {.abi_version = POUF_PARTITION_SYNIC_OVERLAY_ABI_VERSION,
        .struct_size = sizeof(pages), .set_pages = synic_pages};
    PoufPartitionLazyTimerOps lazy = {.abi_version = POUF_PARTITION_LAZY_TIMER_ABI_VERSION,
        .struct_size = sizeof(lazy), .available = lazy_available};
    uint8_t id[16] = {1}; char error[256]; uint32_t available = 0;
    PoufPartitionLazyTimerOps bad = lazy; bad.available = NULL;
    assert(!PoufPartitionCreateWithX64LazyTimers(&ops, &vm, 1, id, &cfg, &cpu, &vm, &auto_ops, &vm,
        &clock, &vm, &pages, &vm, &bad, &available, error, sizeof(error)));
    uint64_t h = PoufPartitionCreateWithX64LazyTimers(&ops, &vm, 1, id, &cfg, &cpu, &vm, &auto_ops, &vm,
        &clock, &vm, &pages, &vm, &lazy, &available, error, sizeof(error));
    assert(h && !error[0]);
    uint32_t cpuid[4] = {0};
    assert(PoufPartitionX64CPUID(h, 1, 0, 0x40000003, cpuid, error, sizeof(error)) == 0 && cpuid[0] == 0x66);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x400000b0, 0x151c, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x400000b1, 2, error, sizeof(error)) == 0);
    uint64_t due = 0; uint32_t armed = 0;
    assert(PoufPartitionTimerDeadline(h, 1, &due, &armed, error, sizeof(error)) == 0 && armed && due == 2);
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0 && vm.interrupts == 0);
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0 && vm.interrupts == 0);
    available = 2;
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) != 0 && vm.interrupts == 0);
    available = 1;
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0 && vm.interrupts == 1);
    assert(PoufPartitionTimerDeadline(h, 1, &due, &armed, error, sizeof(error)) == 0 && !armed);
    uint64_t wake = 99; armed = 9;
    assert(PoufPartitionTimerNextWake(h, 1, 100, 3, &wake, &armed, error, sizeof(error)) == 0 && wake == 105 && !armed);
    wake = 99; armed = 9;
    assert(PoufPartitionTimerNextWake(h, 1, 100, 0, &wake, &armed, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER && wake == 99 && armed == 9);
    assert(PoufPartitionTimerNextWake(h, 2, 100, 3, &wake, &armed, error, sizeof(error)) == POUF_PARTITION_STALE && wake == 99 && armed == 9);
    uint64_t sync[5] = {9, 9, 9, 9, 9};
    assert(PoufPartitionTimeSyncSnapshot(h, 1, sync, error, sizeof(error)) != 0 && sync[0] == 9);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
    h = PoufPartitionCreateWithX64TimeSync(&ops, &vm, 1, id, &cfg, &cpu, &vm, &auto_ops, &vm,
        &clock, &vm, &pages, &vm, &lazy, &available, error, sizeof(error));
    assert(h && !error[0]);
    assert(PoufPartitionTimeSyncSnapshot(h, 2, sync, error, sizeof(error)) == POUF_PARTITION_STALE && sync[0] == 9);
    assert(PoufPartitionTimeSyncSnapshot(h, 1, sync, error, sizeof(error)) == 0);
    for (unsigned i = 0; i < 5; i++) assert(sync[i] == 0);
    uint64_t shutdown[5] = {9, 9, 9, 9, 9};
    assert(PoufPartitionShutdownSnapshot(h, 1, shutdown, error, sizeof(error)) != 0 && shutdown[0] == 9);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
    h = PoufPartitionCreateWithX64Services(&ops, &vm, 1, id, &cfg, &cpu, &vm, &auto_ops, &vm,
        &clock, &vm, &pages, &vm, &lazy, &available, 1, error, sizeof(error));
    assert(h && !error[0]);
    assert(PoufPartitionShutdownSnapshot(h, 2, shutdown, error, sizeof(error)) == POUF_PARTITION_STALE && shutdown[0] == 9);
    assert(PoufPartitionShutdownSnapshot(h, 1, shutdown, error, sizeof(error)) == 0);
    for (unsigned i = 0; i < 5; i++) assert(shutdown[i] == 0);
    assert(PoufPartitionShutdownRequest(h, 2, error, sizeof(error)) == POUF_PARTITION_STALE);
    assert(PoufPartitionShutdownRequest(h, 1, error, sizeof(error)) != 0);
    assert(PoufPartitionTimeSyncSnapshot(h, 1, sync, error, sizeof(error)) == 0);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
    assert(!PoufPartitionCreateWithX64Services(&ops, &vm, 1, id, &cfg, &cpu, &vm, &auto_ops, &vm,
        &clock, &vm, &pages, &vm, &lazy, &available, 2, error, sizeof(error)));
}

typedef struct {
    uint64_t deadline, token;
    int armed, fail_cancel;
    unsigned cancellations;
} TimerHost;
static int timer_host_arm(void *opaque, uint64_t deadline, uint64_t token) {
    TimerHost *host = opaque;
    host->deadline = deadline; host->token = token; host->armed = 1;
    return POUF_IO_OK;
}
static int timer_host_cancel(void *opaque) {
    TimerHost *host = opaque;
    host->cancellations++;
    if (host->fail_cancel) return -1;
    host->armed = 0;
    return POUF_IO_OK;
}

void test_partition_timer_pump(void) {
    PartitionVM vm = {0}; vm.owner = pthread_self();
    PoufPartitionOps ops = {.abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject};
    PoufPartitionDevices cfg = {.abi_version = POUF_PARTITION_DEVICES_ABI_VERSION, .struct_size = sizeof(cfg)};
    PoufPartitionX64Ops cpu = {.abi_version = POUF_PARTITION_X64_ABI_VERSION, .struct_size = sizeof(cpu),
        .validate_page = validate_overlay, .hypercall_overlay = hypercall_overlay, .assist_overlay = assist_overlay};
    PoufPartitionReferenceClockOps clock = {.abi_version = POUF_PARTITION_REFERENCE_CLOCK_ABI_VERSION,
        .struct_size = sizeof(clock), .read = reference_clock_read};
    PoufPartitionSynICOverlayOps pages = {.abi_version = POUF_PARTITION_SYNIC_OVERLAY_ABI_VERSION,
        .struct_size = sizeof(pages), .set_pages = synic_pages};
    PoufPartitionLazyTimerOps lazy = {.abi_version = POUF_PARTITION_LAZY_TIMER_ABI_VERSION,
        .struct_size = sizeof(lazy), .available = lazy_available};
    uint8_t id[16] = {1}; char error[256]; uint32_t available = 1;
    uint64_t h = PoufPartitionCreateWithX64LazyTimers(&ops, &vm, 1, id, &cfg, &cpu, &vm, NULL, NULL,
        &clock, &vm, &pages, &vm, &lazy, &available, error, sizeof(error));
    assert(h && !error[0]);
    TimerHost host = {0};
    PoufPartitionTimerPumpOps timer = {.abi_version = POUF_PARTITION_TIMER_PUMP_ABI_VERSION,
        .struct_size = sizeof(timer), .arm = timer_host_arm, .cancel = timer_host_cancel};
    PoufPartitionTimerPumpOps invalid = timer; invalid.cancel = NULL;
    assert(PoufPartitionTimerPumpCreate(h, 1, 100, 3, &invalid, &host, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionTimerPumpCreate(h, 2, 100, 3, &timer, &host, error, sizeof(error)) == POUF_PARTITION_STALE);
    assert(PoufPartitionTimerPumpCreate(h, 1, 100, 3, &timer, &host, error, sizeof(error)) == 0);
    uint64_t generation = 99;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) != 0 && generation == 99);
    assert(PoufPartitionClose(h, error, sizeof(error)) != 0);
    assert(PoufPartitionTimerPumpResume(h, -1, error, sizeof(error)) == POUF_PARTITION_BAD_REGISTER);
    assert(PoufPartitionTimerPumpResume(h, 0, error, sizeof(error)) == 0 && host.armed && host.deadline == 101);
    uint64_t stale = host.token;
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x400000b0, 0x151c, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x400000b1, 4, error, sizeof(error)) == 0);
    assert(PoufPartitionTimerPumpRefresh(h, 1, error, sizeof(error)) == 0 && host.deadline == 4 && host.token != stale);
    uint32_t current = 9;
    assert(PoufPartitionTimerPumpWake(h, stale, 1, &current, error, sizeof(error)) == 0 && !current);
    uint64_t old = host.token;
    assert(PoufPartitionTimerPumpWake(h, old, 2, &current, error, sizeof(error)) == 0 && current && vm.interrupts == 1);
    assert(host.armed && host.deadline == 105 && host.token != old);
    assert(PoufPartitionTimerPumpPause(h, error, sizeof(error)) == 0 && !host.armed);
    assert(PoufPartitionTimerPumpWake(h, old, 3, &current, error, sizeof(error)) == 0 && !current);
    uint32_t closed = 0;
    assert(PoufPartitionTimerPumpClose(h, &closed, error, sizeof(error)) == 0 && closed);
    assert(PoufPartitionTimerPumpCreate(h, 1, 100, 3, &timer, &host, error, sizeof(error)) == 0);
    assert(PoufPartitionTimerPumpResume(h, 4, error, sizeof(error)) == 0 && host.token != old);
    assert(PoufPartitionTimerPumpWake(h, old, 5, &current, error, sizeof(error)) == 0 && !current);
    host.fail_cancel = 1;
    assert(PoufPartitionTimerPumpPause(h, error, sizeof(error)) != 0);
    closed = 9;
    assert(PoufPartitionTimerPumpClose(h, &closed, error, sizeof(error)) != 0 && !closed);
    assert(PoufPartitionClose(h, error, sizeof(error)) != 0);
    host.fail_cancel = 0;
    assert(PoufPartitionTimerPumpClose(h, &closed, error, sizeof(error)) != 0 && closed);
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) == 0 && generation == 2);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
}

/* Reproduce NetBSD's observed SINT setup and its VMBus 3.0 contact.
 * This is an ABI fixture; it does not execute a guest CPU or APIC. */
void test_partition_netbsd_x64(void) {
    PartitionVM vm = {0}; vm.owner = pthread_self(); vm.auto_vector = 0x90;
    PoufPartitionOps ops = {
        .abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject,
    };
    PoufPartitionDevices cfg = {.abi_version = POUF_PARTITION_DEVICES_ABI_VERSION, .struct_size = sizeof(cfg)};
    PoufPartitionX64Ops cpu = {.abi_version = POUF_PARTITION_X64_ABI_VERSION, .struct_size = sizeof(cpu),
        .validate_page = validate_overlay, .hypercall_overlay = hypercall_overlay, .assist_overlay = assist_overlay};
    PoufPartitionSynICOverlayOps pages = {.abi_version = POUF_PARTITION_SYNIC_OVERLAY_ABI_VERSION,
        .struct_size = sizeof(pages), .set_pages = synic_pages};
    PoufPartitionAutoEOIOps automatic = {.abi_version = POUF_PARTITION_AUTO_EOI_ABI_VERSION,
        .struct_size = sizeof(automatic), .inject = inject_auto_eoi};
    PoufPartitionReferenceClockOps clock = {.abi_version = POUF_PARTITION_REFERENCE_CLOCK_ABI_VERSION,
        .struct_size = sizeof(clock), .read = reference_clock_read};
    uint8_t heartbeat[16] = {1}; char error[256]; uint16_t status = 0xffff;
    uint64_t value = 0;
    uint64_t h = PoufPartitionCreateWithX64SynIC(&ops, &vm, 1, heartbeat, &cfg, &cpu, &vm,
        &automatic, &vm, &clock, &vm, 0, &pages, &vm, error, sizeof(error));
    assert(h && !error[0]);
    uint32_t cpuid[4];
    assert(PoufPartitionX64CPUID(h, 1, 0, 0x40000003, cpuid, error, sizeof(error)) == 0);
    assert(cpuid[0] == 0x66 && cpuid[1] == 0x30);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000000, 1, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000001, 0x8001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000083, 0x1001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000082, 0x2001, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000092, 0x20090, error, sizeof(error)) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000094, 0x20090, error, sizeof(error)) == 0);
    assert(PoufPartitionReadMSR(h, 1, 0, 0x40000092, &value, error, sizeof(error)) == 0 && value == 0x20090);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000080, 1, error, sizeof(error)) == 0);

    uint8_t *call = vm.ram + 0x6000;
    put32(call, 1); put32(call + 8, 1); put32(call + 12, 40);
    put32(call + 16, 14); put32(call + 24, 3u << 16);
    put32(call + 32, 0x3000); put32(call + 40, 0x4000); put32(call + 48, 0x5000);
    vm.blocked = 1;
    assert(PoufPartitionExecuteX64(h, 1, 0, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0);
    assert(get32(vm.ram + 0x1210) == 15 && vm.auto_interrupts == 0);
    memset(call, 0, 256);
    put32(call, 1); put32(call + 8, 1); put32(call + 12, 8); put32(call + 16, 3);
    assert(PoufPartitionExecuteX64(h, 1, 0, 1, 0, 0x5c, 0x6000, &status, error, sizeof(error)) == 0 && status == 0);
    assert(PoufPartitionTick(h, 1, 0, error, sizeof(error)) == 0);
    assert((get32(vm.ram + 0x1204) & 0x100) != 0);
    vm.blocked = 0;
    assert(PoufPartitionTick(h, 1, 1, error, sizeof(error)) == 0 && vm.auto_interrupts == 1);
    assert(store32(&vm, 0x1200, 0) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000084, 0, error, sizeof(error)) == 0);
    assert(get32(vm.ram + 0x1210) == 1 && vm.auto_interrupts == 2 && vm.interrupts == 0);
    assert(store32(&vm, 0x1200, 0) == 0);
    assert(PoufPartitionWriteMSR(h, 1, 0, 0x40000084, 0, error, sizeof(error)) == 0);
    assert(get32(vm.ram + 0x1210) == 4 && vm.auto_interrupts == 3);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
}

static int arm64_clock_read(void *opaque, uint64_t *ticks) {
    PartitionVM *vm = opaque;
    assert(pthread_equal(vm->owner, pthread_self()));
    *ticks = (uint64_t)++vm->net_clock;
    return 0;
}

void test_partition_arm64(void) {
    PartitionVM vm = {0};
    vm.owner = pthread_self();
    PoufPartitionOps ops = {
        .abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject,
    };
    uint8_t instance[16] = {1};
    char error[256];
    uint64_t h = PoufPartitionCreate(&ops, &vm, 1, instance, error, sizeof(error));
    assert(h != 0);
    uint64_t regs[4] = {0x8600ff01, 7, 8, 9};
    assert(PoufPartitionExecuteARM64(h, 1, 0, 0, regs, error, sizeof(error)) == 0);
    assert(regs[0] == 0x4d32ba58 && regs[1] == 0xcd244764 &&
           regs[2] == 0x8eef6c75 && regs[3] == 0x16597024);

    uint8_t *input = vm.ram + 0x8000;
    put64(input, UINT64_MAX); put32(input + 8, 0xfffffffe);
    put32(input + 16, 0x200); /* privileges before OS identification */
    regs[0] = 0x46000001; regs[1] = (1ull << 32) | 0x50;
    regs[2] = 0x8000; regs[3] = 0x9000;
    assert(PoufPartitionExecuteARM64(h, 1, 0, 0, regs, error, sizeof(error)) == 0);
    assert(regs[0] == (1ull << 32) && regs[1] == ((1ull << 32) | 0x50));
    assert(get32(vm.ram + 0x9000) == 0x44 && get32(vm.ram + 0x9004) == 0x20030);
    assert(get32(vm.ram + 0x9008) == 0 && get32(vm.ram + 0x900c) == 0);

    memset(input, 0, 48);
    put64(input, UINT64_MAX); put32(input + 8, 0xfffffffe);
    put32(input + 16, 0x90002); put64(input + 32, 0x1234);
    regs[0] = (1ull << 32) | 0x51; regs[1] = 0x8000; regs[2] = 0; regs[3] = 77;
    assert(PoufPartitionExecuteARM64(h, 1, 0, 1, regs, error, sizeof(error)) == 0);
    assert(regs[0] == (1ull << 32) && regs[3] == 77);
    regs[0] = 0xabcdef; regs[1] = 1; regs[2] = 2; regs[3] = 3;
    assert(PoufPartitionExecuteARM64(h, 1, 0, 0, regs, error, sizeof(error)) == POUF_PARTITION_BAD_INSTRUCTION);
    assert(regs[0] == 0xabcdef && regs[1] == 1 && regs[2] == 2 && regs[3] == 3);
    assert(PoufPartitionExecuteARM64(h, 1, 0, 0x10000, regs, error, sizeof(error)) < 0);
    assert(PoufPartitionExecuteARM64(h, 1, 0, 0, NULL, error, sizeof(error)) < 0);
    /* Fast SMCCC Set/Get uses X0-X7; the legacy Get returns X15-X16. */
    uint64_t fast[18] = {0};
    fast[0] = 0x46000001; fast[1] = (1ull << 32) | 0x10051;
    fast[2] = UINT64_MAX; fast[3] = 0xfffffffe; fast[4] = 0x90002;
    fast[6] = 0x5678;
    assert(PoufPartitionExecuteARM64Fast(h, 1, 0, 0, fast, error, sizeof(error)) == 0);
    assert(fast[0] == (1ull << 32));
    fast[0] = 0x46000001; fast[1] = (1ull << 32) | 0x10050;
    fast[6] = 99; fast[7] = 99;
    assert(PoufPartitionExecuteARM64Fast(h, 1, 0, 0, fast, error, sizeof(error)) == 0);
    assert(fast[0] == (1ull << 32) && fast[6] == 0x5678 && fast[7] == 0);
    memset(fast, 0, sizeof(fast));
    fast[0] = (1ull << 32) | 0x10051; fast[1] = UINT64_MAX;
    fast[2] = 0xfffffffe; fast[3] = 0x90002; fast[5] = 0x9abc;
    assert(PoufPartitionExecuteARM64Fast(h, 1, 0, 1, fast, error, sizeof(error)) == 0);
    assert(fast[0] == (1ull << 32));
    fast[0] = (1ull << 32) | 0x10050; fast[1] = UINT64_MAX;
    fast[2] = 0xfffffffe; fast[3] = 0x90002; fast[15] = fast[16] = 99;
    assert(PoufPartitionExecuteARM64Fast(h, 1, 0, 1, fast, error, sizeof(error)) == 0);
    assert(fast[0] == (1ull << 32) && fast[15] == 0x9abc && fast[16] == 0);
    uint64_t before[18];
    memcpy(before, fast, sizeof(before));
    assert(PoufPartitionExecuteARM64Fast(h, 1, 0, 0, fast, error, sizeof(error)) == POUF_PARTITION_BAD_INSTRUCTION);
    assert(memcmp(before, fast, sizeof(before)) == 0);
    assert(PoufPartitionExecuteARM64Fast(h, 1, 0, 0x10000, fast, error, sizeof(error)) < 0);
    assert(PoufPartitionExecuteARM64Fast(h, 1, 0, 1, NULL, error, sizeof(error)) < 0);
    uint64_t generation = 0;
    assert(PoufPartitionReset(h, &generation, error, sizeof(error)) == 0 && generation == 2);
    regs[0] = 0x8600ff01;
    assert(PoufPartitionExecuteARM64(h, 1, 0, 0, regs, error, sizeof(error)) == POUF_PARTITION_STALE);
    assert(regs[0] == 0x8600ff01);
    fast[0] = (1ull << 32) | 0x10050;
    memcpy(before, fast, sizeof(before));
    assert(PoufPartitionExecuteARM64Fast(h, 1, 0, 1, fast, error, sizeof(error)) == POUF_PARTITION_STALE);
    assert(memcmp(before, fast, sizeof(before)) == 0);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);

    PoufPartitionARM64ClockOps clock = {
        .abi_version = POUF_PARTITION_ARM64_CLOCK_ABI_VERSION,
        .struct_size = sizeof(clock), .read = arm64_clock_read,
    };
    h = PoufPartitionCreateWithARM64(&ops, &vm, 1, instance, NULL, &clock, &vm, error, sizeof(error));
    assert(h != 0);
    memset(input, 0, 24);
    put64(input, UINT64_MAX); put32(input + 8, 0xfffffffe);
    put32(input + 16, 0x200); put32(input + 20, 0x90004);
    regs[0] = 0x46000001; regs[1] = (2ull << 32) | 0x50;
    regs[2] = 0x8000; regs[3] = 0x9000;
    assert(PoufPartitionExecuteARM64(h, 1, 0, 0, regs, error, sizeof(error)) == 0);
    assert(regs[0] == (2ull << 32) && get32(vm.ram + 0x9000) == 0x46);
    assert(get32(vm.ram + 0x9010) == 1);
    regs[0] = 0x46000001;
    assert(PoufPartitionExecuteARM64(h, 1, 0, 0, regs, error, sizeof(error)) == 0);
    assert(get32(vm.ram + 0x9010) == 2);
    assert(PoufPartitionClose(h, error, sizeof(error)) == 0);
}

typedef struct {
    pthread_t owner;
    int64_t now;
    unsigned notices, expired, finalized;
    int fail_finalize;
} FirmwareHost;
static int64_t firmware_now(void *opaque) {
    FirmwareHost *host = opaque;
    assert(pthread_equal(host->owner, pthread_self()));
    return host->now;
}
static int firmware_notice(void *opaque) {
    FirmwareHost *host = opaque;
    assert(pthread_equal(host->owner, pthread_self()));
    host->notices++;
    return 0;
}
static int firmware_expire(void *opaque) {
    FirmwareHost *host = opaque;
    assert(pthread_equal(host->owner, pthread_self()));
    host->expired++;
    return 0;
}
static int firmware_finalize(void *opaque, uint32_t bits) {
    FirmwareHost *host = opaque;
    assert(pthread_equal(host->owner, pthread_self()));
    host->finalized = bits;
    return host->fail_finalize ? -17 : 0;
}
static int firmware_address(void *opaque, uint64_t gpa) {
    FirmwareHost *host = opaque;
    assert(pthread_equal(host->owner, pthread_self()));
    (void)gpa;
    return 0;
}
static int firmware_write(uint64_t h, uint32_t reg, uint32_t value, char *error, size_t cap) {
    int ret = PoufMSVMX64Port(h, 0x28, 1, &reg, error, cap);
    if (ret) return ret;
    return PoufMSVMX64Port(h, 0x2c, 1, &value, error, cap);
}
void test_msvm_x64(void) {
    PartitionVM vm = {0};
    vm.owner = pthread_self();
    FirmwareHost host = {.owner = pthread_self(), .now = 1700000000000000000LL};
    PoufPartitionOps memory = {
        .abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(memory),
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject,
    };
    PoufMSVMX64Ops ops = {
        .abi_version = POUF_MSVM_X64_ABI_VERSION, .struct_size = sizeof(ops),
        .now_ns = firmware_now, .generation_notify = firmware_notice,
        .watchdog_expired = firmware_expire, .boot_finalize = firmware_finalize,
        .diagnostics = firmware_address, .event_log = firmware_address,
    };
    char error[256];
    uint8_t id[16] = {1};
    PoufMSVMX64Ops bad = ops;
    bad.boot_finalize = NULL;
    assert(PoufMSVMX64Create(&memory, &vm, &bad, &host, id, error, sizeof(error)) == 0);
    assert(error[0]);
    uint64_t h = PoufMSVMX64Create(&memory, &vm, &ops, &host, id, error, sizeof(error));
    assert(h && !error[0]);
    assert(firmware_write(h, 0x1a, 48, error, sizeof(error)) == 0 && host.finalized == 48);
    assert(firmware_write(h, 0x1a, 31, error, sizeof(error)) < 0 && host.finalized == 48);
    host.fail_finalize = 1;
    assert(firmware_write(h, 0x1a, 42, error, sizeof(error)) < 0 && host.finalized == 42);
    assert(strstr(error, "boot finalize"));
    host.fail_finalize = 0;
    assert(firmware_write(h, 0x0e, 0x200, error, sizeof(error)) == 0);
    assert(firmware_write(h, 0x0f, 0, error, sizeof(error)) == 0 && vm.ram[0x200] == 1);
    id[0] = 2;
    assert(PoufMSVMX64UpdateGeneration(h, id, error, sizeof(error)) == 0);
    assert(vm.ram[0x200] == 2 && host.notices == 1);
    assert(firmware_write(h, 0x29, 1, error, sizeof(error)) == 0);
    assert(firmware_write(h, 0x27, 3, error, sizeof(error)) == 0);
    int64_t deadline = 0;
    uint32_t armed = 0;
    assert(PoufMSVMX64Deadline(h, &deadline, &armed, error, sizeof(error)) == 0);
    assert(armed == 1 && deadline == host.now + 1000000000LL);
    assert(PoufMSVMX64Poll(h, error, sizeof(error)) == 0 && host.expired == 0);
    host.now = deadline;
    assert(PoufMSVMX64Poll(h, error, sizeof(error)) == 0 && host.expired == 1);
    assert(PoufMSVMX64Poll(h, error, sizeof(error)) == 0 && host.expired == 1);
    uint32_t value = 0x11223344;
    assert(PoufMSVMX64Port(h, 0x29, 0, &value, error, sizeof(error)) < 0 && value == 0x11223344);
    assert(PoufMSVMX64Close(h, error, sizeof(error)) == 0);
    assert(PoufMSVMX64Close(h, error, sizeof(error)) < 0);
}
