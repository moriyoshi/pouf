// Read-only APIC trace for the pinned public QEMU plugin API. This diagnostic
// observes completed writes; it does not implement the Nitro LAPIC policy.
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t plugin_id;
typedef struct { uint8_t *data; unsigned int len; } GByteArray;
typedef uint32_t meminfo;
struct plugin_tb;
struct plugin_insn;
struct plugin_hwaddr;
extern GByteArray *g_byte_array_new(void);
extern uint8_t *g_byte_array_free(GByteArray *, int);
extern void g_free(void *);
extern void qemu_plugin_register_vcpu_tb_trans_cb(plugin_id, void (*)(struct plugin_tb *, void *), void *);
extern void qemu_plugin_register_flush_cb(plugin_id, void (*)(plugin_id, void *), void *);
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern void qemu_plugin_register_vcpu_mem_cb(struct plugin_insn *, void (*)(unsigned int, meminfo, uint64_t, void *), int, int, void *);
extern struct plugin_hwaddr *qemu_plugin_get_hwaddr(meminfo, uint64_t);
extern uint64_t qemu_plugin_hwaddr_phys_addr(const struct plugin_hwaddr *);
extern bool qemu_plugin_hwaddr_is_io(const struct plugin_hwaddr *);
extern bool qemu_plugin_mem_is_store(meminfo);
extern unsigned int qemu_plugin_mem_size_shift(meminfo);
extern int qemu_plugin_read_memory_hwaddr(uint64_t, GByteArray *, size_t);
extern void qemu_plugin_outs(const char *);

__attribute__((visibility("default"))) int qemu_plugin_version = 7;
typedef struct Site {
    struct Site *next;
    uint64_t pc;
    uint8_t data[16];
    size_t len;
} Site;
static pthread_mutex_t sites_lock = PTHREAD_MUTEX_INITIALIZER;
static Site *sites;
static size_t site_count;
static int limit_reported;
static uint64_t lower = 0x10000000, upper = 0x20000000;

static void flush(plugin_id id, void *unused) {
    (void)id; (void)unused;
    pthread_mutex_lock(&sites_lock);
    while (sites) {
        Site *site = sites;
        sites = site->next;
        free(site);
    }
    site_count = 0;
    limit_reported = 0;
    pthread_mutex_unlock(&sites_lock);
}

static int read32(uint64_t addr, uint32_t *out) {
    GByteArray *buffer = g_byte_array_new();
    int result = qemu_plugin_read_memory_hwaddr(addr, buffer, 4);
    unsigned int len = buffer->len;
    uint8_t *data = g_byte_array_free(buffer, 0);
    if (!result && data && len == 4)
        *out = (uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
    else result = -1;
    if (data) g_free(data);
    return result;
}

static void access(unsigned int vp, meminfo info, uint64_t vaddr, void *opaque) {
    const Site *site = opaque;
    if (!qemu_plugin_mem_is_store(info) || qemu_plugin_mem_size_shift(info) != 2) return;
    struct plugin_hwaddr *hw = qemu_plugin_get_hwaddr(info, vaddr);
    if (!hw || !qemu_plugin_hwaddr_is_io(hw)) return;
    uint64_t addr = qemu_plugin_hwaddr_phys_addr(hw);
    if (addr != 0xfee000f0 && addr != 0xfee00300 && addr != 0xfee00310 &&
        addr != 0xfee00350 && addr != 0xfee00360) return;
    uint32_t value = 0, svr = 0;
    int result = read32(addr, &value);
    int svr_result = read32(0xfee000f0, &svr);
    char encoded[33] = {0};
    for (size_t i = 0; i < site->len; i++) snprintf(encoded + i * 2, sizeof encoded - i * 2, "%02x", site->data[i]);
    char line[256];
    snprintf(line, sizeof line, "pouf APIC write vp=%u pc=%llx addr=%llx value=%08x read=%d svr=%08x svr_read=%d bytes=%s\n",
             vp, (unsigned long long)site->pc, (unsigned long long)addr, value, result, svr, svr_result, encoded);
    qemu_plugin_outs(line);
}

static void translate(struct plugin_tb *tb, void *unused) {
    (void)unused;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (pc < lower || pc >= upper) continue;
        Site *site = calloc(1, sizeof *site);
        if (!site) continue;
        site->pc = pc;
        site->len = qemu_plugin_insn_data(insn, site->data, sizeof site->data);
        if (!site->len || site->len > sizeof site->data) { free(site); continue; }
        pthread_mutex_lock(&sites_lock);
        if (site_count >= 262144) {
            int report = !limit_reported;
            limit_reported = 1;
            pthread_mutex_unlock(&sites_lock);
            if (report) qemu_plugin_outs("pouf APIC trace site limit reached\n");
            free(site);
            continue;
        }
        site->next = sites;
        sites = site;
        site_count++;
        pthread_mutex_unlock(&sites_lock);
        // The public memory callback runs after the store; RW=3 is filtered
        // again using qemu_plugin_mem_is_store in the callback.
        qemu_plugin_register_vcpu_mem_cb(insn, access, 0, 3, site);
    }
}

__attribute__((visibility("default"))) int qemu_plugin_install(plugin_id id, const void *info, int argc, char **argv) {
    (void)info;
    for (int i = 0; i < argc; i++) {
        uint64_t *target;
        const char *value;
        if (strncmp(argv[i], "from=", 5) == 0) { target = &lower; value = argv[i] + 5; }
        else if (strncmp(argv[i], "to=", 3) == 0) { target = &upper; value = argv[i] + 3; }
        else return -1;
        if (!*value || *value == '-') return -1;
        errno = 0;
        char *end;
        unsigned long long parsed = strtoull(value, &end, 0);
        if (errno || *end) return -1;
        *target = (uint64_t)parsed;
    }
    if (lower >= upper) return -1;
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    qemu_plugin_register_flush_cb(id, flush, NULL);
    return 0;
}
