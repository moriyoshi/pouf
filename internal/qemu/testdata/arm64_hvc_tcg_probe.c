/* Controlled single-vCPU ARM64 HVC probe. This is not a VM frontend. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "libpouf_vmbus.h"

typedef uint64_t plugin_id;
typedef struct { uint8_t *data; unsigned int len; } ByteArray;
typedef struct { char *data; unsigned int len; } Array;
struct plugin_tb;
struct plugin_insn;
extern ByteArray *g_byte_array_new(void);
extern ByteArray *g_byte_array_append(ByteArray *, const uint8_t *, unsigned int);
extern void g_byte_array_unref(ByteArray *);
extern char *g_array_free(Array *, int);
extern unsigned int g_array_get_element_size(Array *);
extern Array *qemu_plugin_get_registers(void);
extern bool qemu_plugin_read_register(void *, ByteArray *);
extern bool qemu_plugin_write_register(void *, ByteArray *);
extern int qemu_plugin_read_memory_hwaddr(uint64_t, ByteArray *, size_t);
extern int qemu_plugin_write_memory_hwaddr(uint64_t, ByteArray *);
extern void qemu_plugin_register_vcpu_init_cb(plugin_id, void (*)(unsigned int, void *), void *);
extern void qemu_plugin_register_vcpu_tb_trans_cb(plugin_id, void (*)(struct plugin_tb *, void *), void *);
extern void qemu_plugin_register_flush_cb(plugin_id, void (*)(plugin_id, void *), void *);
extern void qemu_plugin_register_vcpu_idle_cb(plugin_id, void (*)(unsigned int, void *), void *);
extern void qemu_plugin_register_vcpu_tb_exec_cb(struct plugin_tb *, void (*)(unsigned int, void *), int, void *);
extern void qemu_plugin_register_atexit_cb(plugin_id, void (*)(plugin_id, void *), void *);
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern uint64_t qemu_plugin_tb_vaddr(const struct plugin_tb *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern int qemu_plugin_translate_vaddr(uint64_t, uint64_t *);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct plugin_insn *, void (*)(unsigned int, void *), int, void *);
extern void qemu_plugin_set_pc(uint64_t);
extern void qemu_plugin_outs(const char *);
__attribute__((visibility("default"))) int qemu_plugin_version = 7;

static void *xreg[18];
static void *pstate_reg;
static void *pc_reg;
static uint64_t partition;
static bool guest_mode;
static bool smccc11;
static bool smccc12;
static bool network_mode;
static bool kvp_mode;
static bool kvp_set_probe;
static bool async_network;
static bool delayed_probe;
static bool halt_probe;
static bool halt_tx_probe;
static const char *disk_path;
/* NetVSP MAC: the fixed one-guest MAC unless mac=XX:XX:XX:XX:XX:XX overrides
 * it with the run's guest NIC MAC (an overlay lease). */
static uint8_t net_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
static bool net_mac_set;
static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
/* Accepts exactly six colon-separated hex octets naming a nonzero unicast MAC.
 * Characters are read in order, so a short string stops at its NUL. */
static bool parse_mac(const char *s, uint8_t out[6]) {
    uint8_t mac[6];
    for (unsigned int i = 0; i < 6; i++) {
        int hi = hex_digit(s[3 * i]);
        if (hi < 0) return false;
        int lo = hex_digit(s[3 * i + 1]);
        if (lo < 0) return false;
        if (s[3 * i + 2] != (i < 5 ? ':' : '\0')) return false;
        mac[i] = (uint8_t)(hi << 4 | lo);
    }
    if (mac[0] & 1) return false;
    if (!(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5])) return false;
    memcpy(out, mac, sizeof mac);
    return true;
}
typedef struct Site { uint64_t pc, block; unsigned int immediate; bool smc; struct Site *next; } Site;
static Site *sites;
static size_t site_count;
static pthread_mutex_t site_lock = PTHREAD_MUTEX_INITIALIZER;
static void fail(const char *message) { qemu_plugin_outs(message); _Exit(1); }
static Site *new_site(uint64_t pc, uint64_t block, unsigned int immediate, bool smc) {
    if (pthread_mutex_lock(&site_lock)) return NULL;
    Site *s = site_count < 65536 ? malloc(sizeof(*s)) : NULL;
    if (s) { *s = (Site){pc, block, immediate, smc, sites}; sites = s; site_count++; }
    pthread_mutex_unlock(&site_lock);
    return s;
}
static void flush_sites(plugin_id id, void *unused) {
    (void)id; (void)unused;
    if (pthread_mutex_lock(&site_lock)) return;
    while (sites) { Site *next = sites->next; free(sites); sites = next; }
    site_count = 0;
    pthread_mutex_unlock(&site_lock);
}
/* This fixed 256 MiB RAM map is valid only for the single-vCPU virt fixture. */
static int guest_validate(void *p, uint64_t a, uint64_t n) {
    (void)p;
    uint64_t end = guest_mode ? UINT64_C(0x80000000) : UINT64_C(0x50000000);
    return a >= UINT64_C(0x40000000) && a <= end && n <= end - a ? 0 : -1;
}
static int guest_read(void *p, uint64_t a, uint8_t *b, size_t n) {
    if (guest_validate(p, a, n) || (n && !b) || n > UINT_MAX) return -1;
    if (!n) return 0;
    ByteArray *data = g_byte_array_new();
    int rc = qemu_plugin_read_memory_hwaddr(a, data, n);
    if (!rc && data->len == n) memcpy(b, data->data, n); else rc = -1;
    g_byte_array_unref(data);
    return rc;
}
static int guest_write(void *p, uint64_t a, const uint8_t *b, size_t n) {
    if (guest_validate(p, a, n) || (n && !b) || n > UINT_MAX) return -1;
    if (!n) return 0;
    ByteArray *data = g_byte_array_new();
    g_byte_array_append(data, b, (unsigned int)n);
    int rc = qemu_plugin_write_memory_hwaddr(a, data);
    g_byte_array_unref(data);
    return rc;
}
/* Only the synchronous single-vCPU fixture touches these words; this is not
 * an atomic implementation for concurrent vCPUs or DMA. */
static int guest_load(void *p, uint64_t a, uint32_t *v) {
    uint8_t b[4];
    if (!v || (a & 3) || guest_read(p, a, b, sizeof b)) return -1;
    *v = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
    return 0;
}
static int guest_store(void *p, uint64_t a, uint32_t v) {
    uint8_t b[4] = {v, v >> 8, v >> 16, v >> 24};
    return (a & 3) ? -1 : guest_write(p, a, b, sizeof b);
}
static int guest_or(void *p, uint64_t a, uint32_t v, uint32_t *previous) {
    if (guest_load(p, a, previous)) return -1;
    return guest_store(p, a, *previous | v);
}
/* Fixture-only mapping: SynIC vector 0x51 is wired to PPI 18 on the first
 * redistributor of QEMU virt's GICv3. This sets the pending latch; it does not
 * model an asserted/deasserted device line or route other vCPUs. */
static unsigned int interrupt_requests;
static bool suppress_irq;
static int fixture_irq(void *p, uint32_t vp, uint8_t vec) {
    (void)p;
    if (vp != 0 || vec != (guest_mode ? 18 : 0x51)) {
        char log[96];
        snprintf(log, sizeof log, "arm64 SynIC unexpected target vp=%u vector=%u\n", vp, vec);
        qemu_plugin_outs(log);
        return -1;
    }
    if (suppress_irq) {
        qemu_plugin_outs("arm64 HVC interrupt deliberately suppressed\n");
        interrupt_requests++;
        return 0;
    }
    uint8_t pending[4] = {0, 0, 4, 0}; /* PPI 18 */
    ByteArray *data = g_byte_array_new();
    g_byte_array_append(data, pending, sizeof pending);
    int rc = qemu_plugin_write_memory_hwaddr(UINT64_C(0x080b0200), data);
    g_byte_array_unref(data);
    if (rc) return -1;
    interrupt_requests++;
    return 0;
}

/* The disk is a caller-supplied disposable raw file. This single-vCPU
 * diagnostic does not protect writes from reset, DMA races or host failure. */
typedef struct { int fd, active; int64_t size; } FixtureDisk;
static FixtureDisk disk = {.fd = -1};
static int disk_open(void *unused, void **lease, int64_t *capacity, uint32_t *readonly) {
    (void)unused;
    if (disk.active || !disk_path || !*disk_path) return -1;
    if (disk.fd < 0) {
        int fd = open(disk_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        struct stat st;
        if (fd < 0) return -1;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 512 || (st.st_size & 511)) {
            close(fd);
            return -1;
        }
        disk.fd = fd;
        disk.size = st.st_size;
    }
    disk.active = 1;
    *lease = &disk; *capacity = disk.size; *readonly = 0;
    qemu_plugin_outs("arm64 StorVSP disk opened\n");
    return 0;
}
static int disk_io(void *lease, int64_t offset, uint8_t *data, size_t size, bool writing) {
    FixtureDisk *d = lease;
    if (!d || !d->active || offset < 0 || offset > d->size || size > (uint64_t)(d->size - offset)) return -1;
    size_t done = 0;
    while (done < size) {
        ssize_t n = writing ? pwrite(d->fd, data + done, size - done, offset + (int64_t)done)
                            : pread(d->fd, data + done, size - done, offset + (int64_t)done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}
static int disk_read(void *lease, int64_t offset, uint8_t *data, size_t size) {
    return disk_io(lease, offset, data, size, false);
}
static int disk_write(void *lease, int64_t offset, const uint8_t *data, size_t size) {
    return disk_io(lease, offset, (uint8_t *)data, size, true);
}
static int disk_flush(void *lease) {
    FixtureDisk *d = lease;
    return d && d->active && fsync(d->fd) == 0 ? 0 : -1;
}
static int disk_close(void *lease) {
    FixtureDisk *d = lease;
    if (!d || !d->active || fsync(d->fd)) return -1;
    d->active = 0;
    return 0;
}
static int clock_read(void *unused, uint64_t *ticks) {
    (void)unused;
    static uint64_t last;
    struct timespec now;
    if (!ticks || clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    uint64_t current = (uint64_t)now.tv_sec * UINT64_C(10000000) + (uint64_t)now.tv_nsec / 100;
    if (current <= last) current = last + 1;
    *ticks = last = current;
    return 0;
}

/* Private single-vCPU bridge to the runner's length-prefixed Ethernet stream.
 * The bounded queue owns partially sent frames until the socket is writable. */
typedef struct { uint8_t data[POUF_PARTITION_MAX_FRAME + 4]; size_t size, offset; } NetFrame;
typedef struct {
    int fd, active, failed, discard;
    NetFrame tx[32]; unsigned head, count;
    uint8_t header[4], rx[POUF_PARTITION_MAX_FRAME];
    size_t header_used, rx_size, rx_used;
    uint64_t sent, received;
} FixtureNet;
static FixtureNet net = {.fd = -1};
static pthread_t wake_thread;
static int wake_fd = -1;
static bool wake_started;
static atomic_bool wake_stop, wake_active, wake_pending, wake_failed;
/* Only the vCPU mutates the queue; the worker observes this readiness hint. */
static atomic_bool wake_tx_pending;
static atomic_bool kvp_work_pending;
static atomic_bool probe_ready, probe_pending, probe_sent;

static int request_network_wake(void) {
    const char request[] = "writel 0x080b0200 0x00040000\n";
    size_t sent = 0;
    while (sent < sizeof request - 1) {
        ssize_t n = send(wake_fd, request + sent, sizeof request - 1 - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    char reply[64]; size_t used = 0;
    do {
        ssize_t n = recv(wake_fd, reply + used, 1, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        used += (size_t)n;
    } while (used < sizeof reply && reply[used - 1] != '\n');
    return used >= 3 && reply[0] == 'O' && reply[1] == 'K' && reply[used - 1] == '\n' ? 0 : -1;
}

/* The worker only requests a diagnostic PPI through the private qtest socket;
 * it never accesses guest memory or the partition. The vCPU callback below
 * handles queued work. Both sockets belong to this disposable test VM. */
static void *network_waker(void *unused) {
    (void)unused;
    bool logged = false;
    bool network_failed = false;
    uint64_t ready_at = 0;
    uint64_t last_kvp_wake = 0;
    while (!atomic_load(&wake_stop)) {
        if (!atomic_load(&wake_active) || atomic_load(&wake_pending)) {
            struct timespec delay = {0, 5000000}; nanosleep(&delay, NULL); continue;
        }
        bool delayed = false, kvp_due = false;
        if (kvp_set_probe && atomic_load(&kvp_work_pending)) {
            struct timespec now;
            if (clock_gettime(CLOCK_MONOTONIC, &now)) goto failed;
            uint64_t ms = (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
            if (!last_kvp_wake || ms - last_kvp_wake >= 50) {
                last_kvp_wake = ms;
                kvp_due = true;
            }
        }
        if (delayed_probe && atomic_load(&probe_ready) && !atomic_load(&probe_sent)) {
            struct timespec now;
            if (clock_gettime(CLOCK_MONOTONIC, &now)) goto failed;
            uint64_t ms = (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
            if (!ready_at) ready_at = ms;
            if (ms - ready_at >= 1000) {
                atomic_store(&probe_pending, true);
                atomic_store(&probe_sent, true);
                delayed = true;
            }
        }
        struct pollfd p = {.fd = net.fd, .events = POLLIN | (atomic_load(&wake_tx_pending) ? POLLOUT : 0)};
        int rc = poll(&p, 1, delayed || kvp_due ? 0 : 20);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (rc && (p.revents & (POLLERR | POLLHUP | POLLNVAL)))) {
            network_failed = true;
            goto failed;
        }
        if (!delayed && !kvp_due && !(p.revents & (POLLIN | POLLOUT))) continue;
        atomic_store(&wake_pending, true);
        if (request_network_wake()) goto failed;
        if (!logged) { qemu_plugin_outs("arm64 NetVSP qtest wake requested\n"); logged = true; }
        if (delayed) qemu_plugin_outs("arm64 NetVSP delayed probe wake requested\n");
    }
    return NULL;
failed:
    /* QEMU can close qtest while shutting down before it invokes the plugin
     * exit callback. Do not terminate from this worker: report the failure to
     * the vCPU if it continues executing, and let orderly teardown join us. */
    if (!atomic_load(&wake_stop)) {
        atomic_store(&wake_failed, true);
        qemu_plugin_outs("arm64 NetVSP asynchronous wake unavailable\n");
        /* If only the network peer failed, the qtest channel can still wake
         * a halted vCPU so it reports the failure instead of waiting forever. */
        if (network_failed) (void)request_network_wake();
    }
    return NULL;
}
static int start_network_waker(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "pouf-net-wake.sock"};
    struct timeval timeout = {.tv_sec = 2};
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) ||
        fcntl(fd, F_SETFD, FD_CLOEXEC)) { close(fd); return -1; }
    wake_fd = fd;
    if (pthread_create(&wake_thread, NULL, network_waker, NULL)) { close(fd); wake_fd = -1; return -1; }
    wake_started = true;
    return 0;
}
static void stop_network_waker(plugin_id id, void *unused) {
    (void)id; (void)unused;
    if (!wake_started) return;
    atomic_store(&wake_stop, true);
    shutdown(wake_fd, SHUT_RDWR);
    pthread_join(wake_thread, NULL);
    close(wake_fd); wake_fd = -1; wake_started = false;
    qemu_plugin_outs("arm64 NetVSP wake worker stopped\n");
}
static int net_flush(FixtureNet *n);
static void check_kvp(void) {
    if (!kvp_mode) return;
    static unsigned checks;
    static bool opened, negotiated;
    static uint64_t token;
    static bool started, complete;
    char error[256];
    if (!negotiated && !(++checks & 63)) {
        uint64_t state[5];
        if (PoufPartitionKVPSnapshot(partition, 1, state, error, sizeof error)) fail("arm64 KVP snapshot failed\n");
        if (state[0] && !opened) { qemu_plugin_outs("arm64 KVP channel opened\n"); opened = true; }
        if (state[1]) { qemu_plugin_outs("arm64 KVP negotiated\n"); negotiated = true; }
    }
    if (!kvp_set_probe || !negotiated || complete) return;
    if (!started) {
        static char key[] = "pouf.arm64.probe";
        static char value[] = "pouf-arm64-value";
        if (PoufPartitionKVPBegin(partition, 1, POUF_KVP_SET, key, sizeof key - 1,
                                   value, sizeof value - 1, &token, error, sizeof error)) fail("arm64 KVP set begin failed\n");
        started = true;
        atomic_store(&kvp_work_pending, true);
        qemu_plugin_outs("arm64 KVP set requested\n");
    } else {
        uint32_t done = 0;
        if (PoufPartitionKVPPoll(partition, token, &done, error, sizeof error)) {
            qemu_plugin_outs(error); qemu_plugin_outs("\n"); fail("arm64 KVP set failed\n");
        }
        if (done) {
            atomic_store(&kvp_work_pending, false);
            complete = true;
            qemu_plugin_outs("arm64 KVP set acknowledged\n");
        }
    }
}
static void process_network_wake(unsigned int vp, void *unused) {
    (void)unused;
    if (atomic_load(&wake_failed)) fail("arm64 NetVSP asynchronous wake failed\n");
    /* Most translated blocks have no pending wake. Avoid an atomic
     * read-modify-write on every block, while retaining the sequentially
     * consistent exchange that claims pending work exactly once. */
    if (vp != 0 || !atomic_load(&wake_pending) ||
        !atomic_exchange(&wake_pending, false)) return;
    char error[256];
    if (net.active && atomic_load(&wake_tx_pending)) {
        if (net_flush(&net)) fail("arm64 NetVSP wake flush failed\n");
        if (halt_tx_probe && !atomic_load(&wake_tx_pending)) qemu_plugin_outs("arm64 wake fixture tx drained\n");
    }
    if (PoufPartitionTick(partition, 1, 0, error, sizeof error)) fail("arm64 NetVSP wake tick failed\n");
    check_kvp();
    static bool logged;
    if (!logged) { qemu_plugin_outs("arm64 NetVSP vCPU wake tick\n"); logged = true; }
}
static void record_halt(unsigned int vp, void *unused) {
    (void)unused;
    static bool logged;
    if (vp == 0 && !logged) { qemu_plugin_outs("arm64 wake fixture halted\n"); logged = true; }
}
static int net_flush(FixtureNet *n) {
    while (n->count) {
        NetFrame *f = &n->tx[n->head];
        ssize_t sent = send(n->fd, f->data + f->offset, f->size - f->offset, MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            atomic_store(&wake_tx_pending, true);
            return 0;
        }
        if (sent <= 0) { n->failed = 1; return -1; }
        f->offset += (size_t)sent;
        if (f->offset == f->size) { n->head = (n->head + 1) % 32; n->count--; }
    }
    atomic_store(&wake_tx_pending, false);
    return 0;
}
static int net_open(void *unused, void **lease) {
    (void)unused;
    if (!lease || net.active || net.failed) return -1;
    if (net.fd < 0) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "network.sock"};
        if (fd < 0) return -1;
        int flags = fcntl(fd, F_GETFL);
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) || flags < 0 ||
            fcntl(fd, F_SETFL, flags | O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC)) {
            close(fd); return -1;
        }
        net.fd = fd;
    }
    if (async_network && !wake_started && start_network_waker()) return -1;
    net.active = 1; *lease = &net;
    if (async_network) atomic_store(&wake_active, true);
    qemu_plugin_outs("arm64 NetVSP network opened\n");
    return 0;
}
static int net_send(void *lease, const uint8_t *data, size_t size) {
    FixtureNet *n = lease;
    if (!n || !n->active || n->failed || !data || size < 14 || size > POUF_PARTITION_MAX_FRAME || net_flush(n)) return -1;
    if (delayed_probe && size >= 34 && data[12] == 0x08 && data[13] == 0x00 &&
        data[26] == 10 && data[27] == 0 && data[28] == 2 && data[29] == 15)
        atomic_store(&probe_ready, true);
    if (delayed_probe && atomic_load(&probe_sent) && size >= 42 &&
        data[0] == 0x52 && data[1] == 0x54 && data[2] == 0 && data[3] == 0xff && data[4] == 0xee && data[5] == 0xdd &&
        data[12] == 0x08 && data[13] == 0x06 && data[20] == 0 && data[21] == 2 &&
        data[28] == 10 && data[29] == 0 && data[30] == 2 && data[31] == 15) {
        static bool logged;
        if (!logged) { qemu_plugin_outs("arm64 NetVSP delayed probe ARP reply\n"); logged = true; }
    }
    if (n->count == 32) return POUF_IO_AGAIN;
    NetFrame *f = &n->tx[(n->head + n->count) % 32];
    f->data[0] = size >> 24; f->data[1] = size >> 16; f->data[2] = size >> 8; f->data[3] = size;
    memcpy(f->data + 4, data, size); f->size = size + 4; f->offset = 0; n->count++;
    if (net_flush(n)) return -1;
    if (!n->sent++) qemu_plugin_outs("arm64 NetVSP transmitted frame\n");
    return POUF_IO_OK;
}
static int net_receive(void *lease, uint8_t *data, size_t capacity, size_t *size) {
    FixtureNet *n = lease;
    if (!n || !n->active || n->failed || !data || !size || net_flush(n)) return -1;
    if (capacity >= 60 && atomic_exchange(&probe_pending, false)) {
        static const uint8_t arp[] = {
            0xff,0xff,0xff,0xff,0xff,0xff, 0x52,0x54,0x00,0xff,0xee,0xdd, 0x08,0x06,
            0x00,0x01,0x08,0x00,0x06,0x04,0x00,0x01, 0x52,0x54,0x00,0xff,0xee,0xdd,
            10,0,2,99, 0,0,0,0,0,0, 10,0,2,15
        };
        memset(data, 0, 60); memcpy(data, arp, sizeof arp); *size = 60;
        qemu_plugin_outs("arm64 NetVSP delayed probe delivered\n");
        return POUF_IO_OK;
    }
    if (n->header_used == 4 && n->rx_size > capacity) n->discard = 1;
    for (;;) {
        uint8_t *dst; size_t left;
        if (n->header_used < 4) { dst = n->header + n->header_used; left = 4 - n->header_used; }
        else if (n->rx_size > sizeof n->rx) {
            dst = n->rx; left = n->rx_size - n->rx_used;
            if (left > sizeof n->rx) left = sizeof n->rx;
        } else { dst = n->rx + n->rx_used; left = n->rx_size - n->rx_used; }
        ssize_t got = recv(n->fd, dst, left, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return POUF_IO_AGAIN;
        if (got <= 0) { n->failed = 1; return -1; }
        if (n->header_used < 4) {
            n->header_used += (size_t)got;
            if (n->header_used == 4) {
                n->rx_size = (size_t)n->header[0] << 24 | (size_t)n->header[1] << 16 | (size_t)n->header[2] << 8 | n->header[3];
                if (n->rx_size < 14 || n->rx_size > 65535) { n->failed = 1; return -1; }
                if (n->rx_size > capacity) n->discard = 1;
            }
        } else {
            n->rx_used += (size_t)got;
            if (n->rx_used == n->rx_size) {
                bool drop = n->discard || n->rx_size > sizeof n->rx ||
                    (n->rx_size > POUF_PARTITION_MAX_FRAME_V1 &&
                     !((n->rx[12] == 0x81 && n->rx[13] == 0x00) || (n->rx[12] == 0x88 && n->rx[13] == 0xa8)));
                if (!drop) { memcpy(data, n->rx, n->rx_size); *size = n->rx_size; }
                n->header_used = n->rx_size = n->rx_used = 0; n->discard = 0;
                if (drop) return POUF_IO_AGAIN;
                if (!n->received++) qemu_plugin_outs("arm64 NetVSP received frame\n");
                return POUF_IO_OK;
            }
        }
    }
}
static int net_close(void *lease) {
    FixtureNet *n = lease;
    if (!n || !n->active || n->failed || net_flush(n)) return -1;
    if (n->header_used) n->discard = 1;
    if (async_network) atomic_store(&wake_active, false);
    n->active = 0;
    return 0;
}

/* Bounded diagnostic polling only; packets arriving after the window need a
 * separate guest wakeup. This is not a general asynchronous device model. */
static void idle(unsigned int vp, void *unused) {
    (void)unused;
    if (vp != 0 || !partition || !net.active || net.failed) return;
    unsigned before = interrupt_requests;
    for (unsigned i = 0; i < 10; i++) {
        char error[256];
        if (PoufPartitionTick(partition, 1, 0, error, sizeof error)) fail("arm64 NetVSP idle tick failed\n");
        if (interrupt_requests != before) return;
        struct pollfd p = {.fd = net.fd, .events = POLLIN | (net.count ? POLLOUT : 0)};
        int rc = poll(&p, 1, 10);
        if (rc < 0 && errno != EINTR) fail("arm64 NetVSP idle poll failed\n");
        if (rc > 0 && (p.revents & (POLLERR | POLLHUP | POLLNVAL))) fail("arm64 NetVSP peer closed\n");
    }
}

static void init(unsigned int vp, void *unused) {
    (void)unused;
    if (vp != 0) fail("arm64 HVC probe unexpected vCPU\n");
    Array *array = qemu_plugin_get_registers();
    if (!array || sizeof(uintptr_t) != 8 || g_array_get_element_size(array) != 32 || array->len > 1024) fail("arm64 HVC register enumeration failed\n");
    for (unsigned int i = 0; i < array->len; i++) {
        void *handle = NULL; const char *name = NULL;
        const char *row = array->data + (size_t)i * 32;
        memcpy(&handle, row, sizeof handle); memcpy(&name, row + sizeof handle, sizeof name);
        if (!name || !handle) continue;
        if (!strcmp(name, "cpsr")) pstate_reg = handle;
        if (!strcmp(name, "pc")) pc_reg = handle;
        for (unsigned int n = 0; n < 18; n++) {
            char wanted[5]; snprintf(wanted, sizeof wanted, "x%u", n);
            if (!strcmp(name, wanted)) xreg[n] = handle;
        }
    }
    g_array_free(array, 1);
    for (unsigned int i = 0; i < 18; i++) if (!xreg[i]) fail("arm64 HVC register missing\n");
    if (!pstate_reg) fail("arm64 HVC PSTATE register missing\n");
    if (!pc_reg) fail("arm64 HVC PC register missing\n");
    PoufPartitionOps ops = { .abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof(ops),
        .validate = guest_validate, .read = guest_read, .write = guest_write,
        .load32 = guest_load, .store32 = guest_store, .or32 = guest_or, .inject = fixture_irq };
    uint8_t id[16] = {1}; char error[256];
    if (disk_path || network_mode || kvp_mode) {
        static const char serial[] = "POUF-ARM64-TEST";
        PoufPartitionDiskOps disk_ops = {.abi_version = POUF_PARTITION_DISK_ABI_VERSION,
            .struct_size = sizeof disk_ops, .open = disk_open, .read = disk_read,
            .write = disk_write, .flush = disk_flush, .close = disk_close};
        PoufPartitionNetOps net_ops = {.abi_version = POUF_PARTITION_NET_ABI_VERSION,
            .struct_size = sizeof net_ops, .open = net_open, .send = net_send,
            .receive = net_receive, .close = net_close};
        PoufPartitionDevices devices = {.abi_version = POUF_PARTITION_DEVICES_ABI_VERSION,
            .struct_size = sizeof devices};
        if (disk_path) {
            devices.disk_ops = &disk_ops; devices.disk_id[0] = 2;
            devices.disk_serial = serial; devices.disk_serial_size = sizeof serial - 1;
        }
        if (network_mode) {
            devices.net_ops = &net_ops; devices.net_id[0] = 3;
            memcpy(devices.mac, net_mac, sizeof net_mac);
        }
        if (kvp_mode) devices.enable_kvp = 1;
        PoufPartitionARM64ClockOps clock = {.abi_version = POUF_PARTITION_ARM64_CLOCK_ABI_VERSION,
            .struct_size = sizeof clock, .read = clock_read};
        partition = PoufPartitionCreateWithARM64(&ops, NULL, 1, id, &devices, &clock, NULL, error, sizeof error);
    } else {
        partition = PoufPartitionCreate(&ops, NULL, 1, id, error, sizeof error);
    }
    if (!partition) {
        qemu_plugin_outs(error);
        qemu_plugin_outs("\n");
        fail("arm64 HVC partition create failed\n");
    }
    if (kvp_mode) {
        uint64_t state[5];
        if (PoufPartitionKVPSnapshot(partition, 1, state, error, sizeof error)) fail("arm64 KVP configuration unavailable\n");
        qemu_plugin_outs("arm64 KVP configured\n");
    }
    if (halt_probe) {
        void *lease = NULL;
        if (net_open(NULL, &lease) || lease != &net) fail("arm64 wake fixture network setup failed\n");
        if (halt_tx_probe) {
            int size = 4096;
            if (setsockopt(net.fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size)) fail("arm64 wake fixture socket sizing failed\n");
            uint8_t frame[1514] = {0};
            for (unsigned i = 0; i < 32 && !atomic_load(&wake_tx_pending); i++) {
                if (net_send(&net, frame, sizeof frame) != POUF_IO_OK) fail("arm64 wake fixture tx setup failed\n");
            }
            if (!atomic_load(&wake_tx_pending)) fail("arm64 wake fixture did not reach backpressure\n");
            qemu_plugin_outs("arm64 wake fixture tx queued\n");
        }
    }
}
static uint64_t read_x(unsigned int i) {
    ByteArray *b = g_byte_array_new(); uint64_t v = 0;
    if (!qemu_plugin_read_register(xreg[i], b) || b->len != 8) fail("arm64 HVC register read failed\n");
    for (unsigned int j = 0; j < 8; j++) v |= (uint64_t)b->data[j] << (8*j);
    g_byte_array_unref(b); return v;
}
static uint64_t runtime_pc(const Site *site) {
    ByteArray *b = g_byte_array_new();
    if (!qemu_plugin_read_register(pc_reg, b) || b->len != 8) fail("arm64 HVC PC read failed\n");
    uint64_t current = 0, expected = 0, actual = 0;
    for (unsigned int j = 0; j < 8; j++) current |= (uint64_t)b->data[j] << (8*j);
    g_byte_array_unref(b);
    if (site->pc < site->block || !qemu_plugin_translate_vaddr(site->pc, &expected))
        fail("arm64 HVC original PC translation failed\n");
    if (qemu_plugin_translate_vaddr(current, &actual) && actual == expected) return current;
    uint64_t offset = site->pc - site->block;
    if (current > UINT64_MAX - offset || !qemu_plugin_translate_vaddr(current + offset, &actual) || actual != expected)
        fail("arm64 HVC runtime PC translation mismatch\n");
    return current + offset;
}
static void write_x(unsigned int i, uint64_t v) {
    uint8_t data[8]; for (unsigned int j = 0; j < 8; j++) data[j] = v >> (8*j);
    ByteArray *b = g_byte_array_new(); g_byte_array_append(b, data, sizeof data);
    if (!qemu_plugin_write_register(xreg[i], b)) fail("arm64 HVC register write failed\n");
    g_byte_array_unref(b);
}
static void execute(unsigned int vp, void *opaque) {
    if (vp != 0 || !partition) fail("arm64 HVC partition unavailable\n");
    const Site *site = opaque;
    if (!site) fail("arm64 HVC instruction site missing\n");
    unsigned int immediate = site->immediate;
    ByteArray *state = g_byte_array_new();
    if (!qemu_plugin_read_register(pstate_reg, state) || state->len < 4) fail("arm64 HVC PSTATE read failed\n");
    unsigned int mode = state->data[0] & 15;
    g_byte_array_unref(state);
    /* This fixture handles only AArch64 EL1 callers. Let QEMU raise the
     * architectural exception for EL0 and handle other execution levels. */
    if (mode != 4 && mode != 5) return;
    uint64_t regs[18], before[18]; char error[256];
    for (unsigned int i = 0; i < 18; i++) regs[i] = before[i] = read_x(i);
    if (guest_mode && immediate == 1) {
        uint64_t code = regs[0] & UINT64_C(0xffff);
        if (code == 0x50 || code == 0x51 || code == 0x5c || code == 0x5d) {
            char log[96];
            snprintf(log, sizeof log, "arm64 legacy HVC control=%016llx\n", (unsigned long long)regs[0]);
            qemu_plugin_outs(log);
        }
        return;
    }
    if (guest_mode && immediate == 0 &&
        (regs[0] == UINT64_C(0x46000001) || regs[0] == UINT64_C(0x8400000a) || regs[0] == UINT64_C(0x80000000) ||
         regs[0] == UINT64_C(0x80000001) || regs[0] == UINT64_C(0x8600ff01))) {
        static unsigned hypercall_logs;
        if (regs[0] != UINT64_C(0x46000001) || hypercall_logs++ < 64) {
            char log[128];
            snprintf(log, sizeof log, "arm64 SMCCC %s function=%08llx argument=%08llx\n",
                     site->smc ? "SMC" : "HVC", (unsigned long long)regs[0], (unsigned long long)regs[1]);
            qemu_plugin_outs(log);
        }
    }
    /* Trace SMC without intercepting it; only HVC is emulated here. */
    if (site->smc) return;
    /* Private version-discovery experiment; this is not a complete SMCCC
     * implementation and must not be advertised by a general VM frontend. */
    if ((smccc11 || smccc12) && immediate == 0 &&
        ((regs[0] == UINT64_C(0x8400000a) && regs[1] == UINT64_C(0x80000000)) ||
         regs[0] == UINT64_C(0x80000000) || regs[0] == UINT64_C(0x80000001))) {
        uint64_t pc = runtime_pc(site);
        uint64_t result = regs[0] == UINT64_C(0x8400000a) ? 0 :
            regs[0] == UINT64_C(0x80000000) ? (smccc12 ? UINT64_C(0x10002) : UINT64_C(0x10001)) :
            regs[1] == UINT64_C(0x80000001) ? 0 : UINT64_C(0xffffffff);
        write_x(0, result);
        qemu_plugin_set_pc(pc + 4);
        return;
    }
    if (immediate == 0 && regs[0] != UINT64_C(0x46000001) && regs[0] != UINT64_C(0x8600ff01)) return;
    if (immediate == 1 && (regs[0] & UINT64_C(0xffff)) != 0x50 && (regs[0] & UINT64_C(0xffff)) != 0x51 &&
        (regs[0] & UINT64_C(0xffff)) != 0x5c && (regs[0] & UINT64_C(0xffff)) != 0x5d) return;
    uint64_t pc = runtime_pc(site);
    if (pc >= UINT64_C(0x80080000) && pc < UINT64_C(0x80081000))
        qemu_plugin_outs("arm64 HVC translated alias\n");
    if (guest_mode && immediate == 0 && regs[0] == UINT64_C(0x8600ff01))
        qemu_plugin_outs("arm64 guest requested Hyper-V UID\n");
    uint64_t control = regs[immediate == 0 ? 1 : 0];
    bool fast_register = (control & UINT64_C(0x10000)) &&
        ((control & UINT64_C(0xffff)) == 0x50 || (control & UINT64_C(0xffff)) == 0x51);
    int rc;
    if ((immediate == 1 || regs[0] == UINT64_C(0x46000001)) && fast_register)
        rc = PoufPartitionExecuteARM64Fast(partition, 1, 0, immediate, regs, error, sizeof error);
    else
        rc = PoufPartitionExecuteARM64(partition, 1, 0, immediate, regs, error, sizeof error);
    if (rc) fail("arm64 HVC partition call failed\n");
    if (((control & UINT64_C(0xffff)) == 0x5c || (guest_mode && (control & UINT64_C(0xffff)) == 0x5d)) && regs[0] == 0) {
        int tick = PoufPartitionTick(partition, 1, 0, error, sizeof error);
        if (tick) {
            qemu_plugin_outs(error);
            qemu_plugin_outs("\n");
        }
        if (tick || (!guest_mode && !interrupt_requests))
            fail("arm64 HVC VMBus contact delivery failed\n");
        check_kvp();
    }
    for (unsigned int i = 0; i < 18; i++) if (regs[i] != before[i]) write_x(i, regs[i]);
    qemu_plugin_set_pc(pc + 4);
}
static void translate(struct plugin_tb *tb, void *unused) {
    (void)unused;
    if (async_network) qemu_plugin_register_vcpu_tb_exec_cb(tb, process_network_wake, 0, NULL);
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i); uint8_t b[4];
        if (qemu_plugin_insn_data(insn, b, sizeof b) != sizeof b) continue;
        uint32_t op = (uint32_t)b[0] | (uint32_t)b[1]<<8 | (uint32_t)b[2]<<16 | (uint32_t)b[3]<<24;
        unsigned int imm = (op >> 5) & 0xffff;
        bool is_hvc = (op & 0xffe0001f) == 0xd4000002;
        bool is_smc = guest_mode && (op & 0xffe0001f) == 0xd4000003;
        if ((is_hvc || is_smc) && imm <= 1) {
            uint64_t pc = qemu_plugin_insn_vaddr(insn);
            if (!guest_mode && !((pc >= 0x40080000 && pc < 0x40081000) || (pc >= 0x80080000 && pc < 0x80081000))) continue;
            Site *site = new_site(pc, qemu_plugin_tb_vaddr(tb), imm, is_smc);
            if (!site) fail("arm64 HVC instruction site allocation failed\n");
            qemu_plugin_register_vcpu_insn_exec_cb(insn, execute, 3, site);
        }
    }
}
__attribute__((visibility("default"))) int qemu_plugin_install(plugin_id id, const void *info, int argc, char **argv) {
    (void)info;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "guest=on")) guest_mode = true;
        else if (!strcmp(argv[i], "suppress-irq=on")) suppress_irq = true;
        else if (!strcmp(argv[i], "smccc11=on")) smccc11 = true;
        else if (!strcmp(argv[i], "smccc12=on")) smccc12 = true;
        else if (!strcmp(argv[i], "net=on")) network_mode = true;
        else if (!strcmp(argv[i], "kvp=on")) kvp_mode = true;
        else if (!strcmp(argv[i], "kvp-set-probe=on")) kvp_set_probe = true;
        else if (!strcmp(argv[i], "async-net=on")) async_network = true;
        else if (!strcmp(argv[i], "delayed-probe=on")) delayed_probe = true;
        else if (!strcmp(argv[i], "halt-probe=on")) halt_probe = true;
        else if (!strcmp(argv[i], "halt-tx=on")) halt_tx_probe = true;
        else if (!strncmp(argv[i], "disk=", 5) && argv[i][5]) disk_path = argv[i] + 5;
        else if (!strncmp(argv[i], "mac=", 4) && !net_mac_set && parse_mac(argv[i] + 4, net_mac)) net_mac_set = true;
        else return -1;
    }
    if (net_mac_set && !network_mode) return -1;
    if ((smccc11 || smccc12) && !guest_mode) return -1;
    if (smccc11 && smccc12) return -1;
    if ((disk_path || network_mode || kvp_mode) && !guest_mode) return -1;
    if (async_network && !network_mode) return -1;
    if (kvp_set_probe && (!kvp_mode || !async_network)) return -1;
    if (delayed_probe && !async_network) return -1;
    if (halt_probe && (!async_network || !guest_mode)) return -1;
    if (halt_tx_probe && !halt_probe) return -1;
    qemu_plugin_register_vcpu_init_cb(id, init, NULL);
    qemu_plugin_register_flush_cb(id, flush_sites, NULL);
    if (network_mode && !async_network) qemu_plugin_register_vcpu_idle_cb(id, idle, NULL);
    if (async_network) qemu_plugin_register_atexit_cb(id, stop_network_waker, NULL);
    if (halt_probe) qemu_plugin_register_vcpu_idle_cb(id, record_halt, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    return 0;
}
