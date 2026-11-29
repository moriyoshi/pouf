// Controlled, single-vCPU VMBus contact probe. This is not a VM backend.
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "libpouf_vmbus.h"
#include "tcg_plugin_x2apic_trampoline.h"

typedef uint64_t plugin_id;
// GLib's documented public array views.
typedef struct { uint8_t *data; unsigned int len; } GByteArray;
typedef struct { char *data; unsigned int len; } GArray;
struct plugin_tb;
struct plugin_insn;
extern GByteArray *g_byte_array_new(void);
extern GByteArray *g_byte_array_append(GByteArray *, const uint8_t *, unsigned int);
extern void g_byte_array_unref(GByteArray *);
extern uint8_t *g_byte_array_free(GByteArray *, int);
extern void g_free(void *);
extern unsigned int g_array_get_element_size(GArray *);
extern char *g_array_free(GArray *, int);
extern GArray *qemu_plugin_get_registers(void);
extern int qemu_plugin_read_register(void *, GByteArray *);
extern int qemu_plugin_write_register(void *, GByteArray *);
extern void qemu_plugin_register_vcpu_init_cb(plugin_id, void (*)(unsigned int, void *), void *);
extern void qemu_plugin_register_vcpu_idle_cb(plugin_id, void (*)(unsigned int, void *), void *);
extern void qemu_plugin_register_atexit_cb(plugin_id, void (*)(plugin_id, void *), void *);
extern void qemu_plugin_register_vcpu_tb_trans_cb(plugin_id, void (*)(struct plugin_tb *, void *), void *);
extern void qemu_plugin_register_vcpu_tb_exec_cb(struct plugin_tb *, void (*)(unsigned int, void *), int, void *);
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern uint64_t qemu_plugin_tb_vaddr(const struct plugin_tb *);
extern void qemu_plugin_register_flush_cb(plugin_id, void (*)(plugin_id, void *), void *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct plugin_insn *, void (*)(unsigned int, void *), int, void *);
extern int qemu_plugin_write_memory_hwaddr(uint64_t, GByteArray *);
extern int qemu_plugin_read_memory_hwaddr(uint64_t, GByteArray *, size_t);
extern int qemu_plugin_translate_vaddr(uint64_t, uint64_t *);
extern void qemu_plugin_register_vcpu_discon_cb(plugin_id, int, void (*)(unsigned int, int, uint64_t, uint64_t, void *), void *);
extern void qemu_plugin_outs(const char *);
extern void qemu_plugin_set_pc(uint64_t);

__attribute__((visibility("default"))) int qemu_plugin_version = 7;
static int stage;
// The BSP publishes only a fully initialized partition to other vCPUs.
static _Atomic uint64_t partition;
// Zero is idle; otherwise bit 8 marks a pending interrupt and bits 0-7 hold
// its vector. A single atomic value keeps the vector and pending state paired.
static _Atomic unsigned pending_auto[2];
// Private external MSI diagnostic. The packet socket preserves request/ack
// order; no vCPU callback waits for route programming or guest execution.
static int external_msi_mode, external_msi_fd = -1, worker_pump_mode;
static _Atomic int external_msi_kernel;
static _Atomic int worker_pump_active, worker_pump_stop;
static pthread_t worker_pump_thread;
static int worker_memory_mode, worker_memory_fd = -1;
static _Thread_local int on_worker_thread;
static uint64_t worker_memory_sequence;
static int worker_memory_transfer(uint64_t address, const uint8_t *data, size_t size) {
    if (worker_memory_fd < 0 || size == 0 || size > (1u << 20) || worker_memory_sequence == UINT64_MAX) return -1;
    uint8_t header[24] = {0x50, 0x55, 0x4d, 0x31}, ack[16];
    uint64_t seq = ++worker_memory_sequence;
    for (unsigned i = 0; i < 4; i++) header[4+i] = (uint8_t)(size >> (8*i));
    for (unsigned i = 0; i < 8; i++) { header[8+i] = (uint8_t)(seq >> (8*i)); header[16+i] = (uint8_t)(address >> (8*i)); }
    const uint8_t *parts[] = {header, data}; size_t lengths[] = {sizeof header, size};
    for (unsigned part = 0; part < 2; part++) for (size_t off = 0; off < lengths[part];) {
        ssize_t n = send(worker_memory_fd, parts[part] + off, lengths[part] - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    for (size_t off = 0; off < sizeof ack;) {
        ssize_t n = recv(worker_memory_fd, ack + off, sizeof ack - off, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    if (memcmp(ack, header, 4) || ack[4] || ack[5] || ack[6] || ack[7] || memcmp(ack+8, header+8, 8)) return -1;
    return 0;
}
// Covers both 48-bit and 57-bit high canonical ranges. Hypercall interception
// also verifies active long mode, supervisor privilege, and translated GPA.
static int high_x86_address(uint64_t pc) { return pc >= UINT64_C(0xff00000000000000); }
static pthread_mutex_t external_msi_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t external_msi_next;
static uint64_t external_msi_ids[2];
// This pending_auto bit records that EOI has occurred but the packet socket
// could not accept the acknowledgement. The VP slot remains occupied.
#define EXTERNAL_MSI_ACK_PENDING 0x200u
static void failure(const char *error);

static int external_msi_packet(uint8_t kind, unsigned vp, uint8_t vector, uint64_t id) {
    uint8_t packet[16] = {kind, (uint8_t)vp, vector};
    for (unsigned i = 0; i < 8; i++) packet[8 + i] = (uint8_t)(id >> (i * 8));
    ssize_t n;
    do { n = send(external_msi_fd, packet, sizeof packet, MSG_DONTWAIT | MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    if (n == (ssize_t)sizeof packet) return 0;
    return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) ? POUF_IO_AGAIN : -1;
}

static int external_msi_request(unsigned vp, uint8_t vector) {
    if (pthread_mutex_lock(&external_msi_lock)) return -1;
    int result = -1;
    if (external_msi_ids[vp]) result = POUF_IO_AGAIN;
    else if (external_msi_fd >= 0 && external_msi_next != UINT64_MAX) {
        unsigned expected = 0, token = 0x100u | vector;
        if (!atomic_compare_exchange_strong(&pending_auto[vp], &expected, token)) result = POUF_IO_AGAIN;
        else {
            uint64_t id = external_msi_next + 1;
            external_msi_ids[vp] = id;
            result = external_msi_packet(1, vp, vector, id);
            if (result == 0) external_msi_next = id;
            else {
                external_msi_ids[vp] = 0;
                atomic_store(&pending_auto[vp], 0);
            }
        }
    }
    pthread_mutex_unlock(&external_msi_lock);
    return result;
}

// Returns zero for an interrupt delivered by the original firmware path,
// one for an acknowledged external request, -1 for a broken channel, -2 for
// socket backpressure, and -3 for a changed token.
static int external_msi_ack(unsigned vp, unsigned token) {
    if (pthread_mutex_lock(&external_msi_lock)) return -1;
    int result = 0;
    uint64_t id = external_msi_ids[vp];
    if (id) {
        if (atomic_load(&pending_auto[vp]) != token) result = -3;
        else {
            int sent = external_msi_packet(2, vp, (uint8_t)token, id);
            if (sent == 0) {
                external_msi_ids[vp] = 0;
                atomic_store(&pending_auto[vp], 0);
                result = 1;
            } else result = sent == POUF_IO_AGAIN ? -2 : -1;
        }
    }
    pthread_mutex_unlock(&external_msi_lock);
    return result;
}
static int suppress_eoi;
static int page_mode;
static int guest_mode;
static int network_mode;
static int resource_mode;
static int disk_mode;
static int optical_mode;
static int kvp_mode, kvp_active_logged;
static int timesync_mode, timesync_reply_logged;
static int shutdown_mode, shutdown_negotiated_logged, shutdown_request_mode;
static int shutdown_requested, shutdown_ack_logged;
static uint16_t hyperv_pm_control = 1; // SCI_EN: ACPI is already enabled.
static unsigned hyperv_pm_access_logs;
static _Atomic uint16_t hyperv_gpe_status, hyperv_gpe_enable;
static int kvp_probe_mode, kvp_probe_stage;
static uint64_t kvp_probe_token;
static int force_32_mode;
static int static_instruction_pc;
static int idle_pump_mode, idle_arp_probe;
// Two-vCPU experiments only; this does not make shared plugin state safe.
static int smp_probe;
static int x2apic_mode, x2apic_trampoline_active;
static int firmware_io_mode, firmware_io64_mode, firmware_sec_mode, firmware_hyperv_mode, firmware_timer_probe, firmware_timer_expire, firmware_timer_deliver, firmware_continue, firmware_boot, firmware_ram256, firmware_ram1024, firmware_efi_exit, firmware_netbsd, firmware_netbsd_install, firmware_netbsd_live, firmware_no_synic, firmware_linux;
static int firmware_ram2048, firmware_ram3072, firmware_ram4096, firmware_ram6144, firmware_ram8192;
static int firmware_q35_split_ram;
static int high_ram_read_logged, high_ram_write_logged;
static int firmware_guest;
static _Atomic int firmware_timer_injected, firmware_timer_eoi;
static int firmware_event_seen;
static uint64_t firmware_sec_entry, firmware_sec_fv;
static _Atomic int firmware_sec_entered;
static uint32_t firmware_selector, firmware_diag_gpa;
static uint64_t firmware_sec_blocks;
static uint64_t firmware_device;
static uint64_t x2apic_return_pc;
static int idle_callback_active, idle_frame_sent, idle_frame_answered, guest_ipv4_ready;
static unsigned int idle_ready_callbacks;
static int64_t idle_ready_start_ns;
static _Atomic int marker_valid;
static int marker_mode;
static uint64_t heartbeat_replies_logged, sampled_blocks;
static int heartbeat_delay_probe, heartbeat_delay_done, heartbeat_timeout_logged, heartbeat_recovery_logged;
static _Atomic int pump_failed;
static _Atomic int64_t last_pump_ns;
static uint64_t host_timer_deadline, host_timer_token;
static int host_timer_armed, timer_deadline_logged, timer_callback_logged;
static _Atomic int timer_count_observed;
static _Atomic int timer_refresh_needed;
static int request_ap_wake(void);
static void failure(const char *error);
static void *reg_rax, *reg_rbx, *reg_rcx, *reg_rdx, *reg_rbp, *reg_cs, *reg_cr0, *reg_rip, *reg_efer;
struct secondary_registers {
    void *rax, *rbx, *rcx, *rdx, *cs, *cr0, *rip, *efer;
    _Atomic int marker_valid;
    int marker_mode;
};
static struct secondary_registers secondary;

// Shared with the AP marker and hypercall callbacks. Mapping transitions
// still require vCPU quiescence, which this diagnostic does not provide.
static _Atomic uint64_t hypercall_page;
static _Atomic uint64_t hypercall_vaddr;
// Distinguish a page that moved away and back while a marker was translated.
// This protects marker publication, not execution or DMA during a transition.
static _Atomic uint64_t hypercall_overlay_epoch;
static uint8_t hypercall_backing[4096];
// Records are immutable once published and live until the next TB flush, when
// no translation can refer to them. Retranslating the same instruction in
// the same block, for example after a process exits and the same mapping is
// reused, shares the existing record instead of allocating another.
typedef struct InstructionSite {
    uint64_t pc, tb_pc;
    int marker_mode;
    struct InstructionSite *next, *hash_next;
} InstructionSite;
#define INSTRUCTION_SITE_LIMIT 262144
#define INSTRUCTION_SITE_BUCKETS 65536
static InstructionSite *instruction_sites;
static InstructionSite *instruction_site_buckets[INSTRUCTION_SITE_BUCKETS];
static size_t instruction_site_count;
static int instruction_site_inline_logged;
static pthread_mutex_t instruction_sites_lock = PTHREAD_MUTEX_INITIALIZER;

static size_t instruction_site_bucket(uint64_t pc, uint64_t tb_pc, int marker_mode) {
    uint64_t h = (pc ^ (tb_pc * UINT64_C(0x9e3779b97f4a7c15)) ^ (uint64_t)marker_mode) * UINT64_C(0xff51afd7ed558ccd);
    return (size_t)(h >> 48) % INSTRUCTION_SITE_BUCKETS;
}

static InstructionSite *instruction_site(uint64_t pc, uint64_t tb_pc, int marker_mode) {
    if (pthread_mutex_lock(&instruction_sites_lock)) return NULL;
    size_t bucket = instruction_site_bucket(pc, tb_pc, marker_mode);
    InstructionSite *site = instruction_site_buckets[bucket];
    while (site && (site->pc != pc || site->tb_pc != tb_pc || site->marker_mode != marker_mode)) site = site->hash_next;
    if (!site && instruction_site_count < INSTRUCTION_SITE_LIMIT && (site = malloc(sizeof *site))) {
        site->pc = pc; site->tb_pc = tb_pc; site->marker_mode = marker_mode;
        site->next = instruction_sites; instruction_sites = site;
        site->hash_next = instruction_site_buckets[bucket]; instruction_site_buckets[bucket] = site;
        instruction_site_count++;
    }
    pthread_mutex_unlock(&instruction_sites_lock);
    return site;
}

// Retained for the standalone fixture, which exercises the record table.
__attribute__((unused)) static InstructionSite *new_instruction_site(uint64_t pc, uint64_t tb_pc) {
    return instruction_site(pc, tb_pc, 0);
}

// When the record table is full, a site whose fields fit is encoded in the
// callback pointer itself: bit 0 tags it, bit 1 is the marker mode, bits
// 2-14 the offset from the block start and bits 15-63 the sign-extended
// instruction address. That covers 4-level-paging canonical addresses.
// Allocated records are at least 2-byte aligned, so bit 0 is clear for them.
#define INLINE_SITE_OFFSET_BITS 13
#define INLINE_SITE_PC_SHIFT (2 + INLINE_SITE_OFFSET_BITS)
static void *inline_instruction_site(uint64_t pc, uint64_t tb_pc, int marker_mode) {
    if (sizeof(uintptr_t) != sizeof(uint64_t) || pc < tb_pc || pc - tb_pc >= (UINT64_C(1) << INLINE_SITE_OFFSET_BITS) ||
        (uint64_t)((int64_t)(pc << INLINE_SITE_PC_SHIFT) >> INLINE_SITE_PC_SHIFT) != pc) return NULL;
    return (void *)(uintptr_t)((pc << INLINE_SITE_PC_SHIFT) | ((pc - tb_pc) << 2) | ((uint64_t)(marker_mode != 0) << 1) | 1);
}

// Returns a callback context for a guest-mode instruction site, or NULL only
// when neither a record nor an inline encoding is available. Leaving such a
// site uninstrumented would change guest-visible behavior, so it stays fatal.
static void *instruction_site_context(uint64_t pc, uint64_t tb_pc, int marker_mode) {
    InstructionSite *site = instruction_site(pc, tb_pc, marker_mode);
    if (site) return site;
    void *encoded = inline_instruction_site(pc, tb_pc, marker_mode);
    if (encoded && !__atomic_exchange_n(&instruction_site_inline_logged, 1, __ATOMIC_RELAXED))
        qemu_plugin_outs("pouf instruction site table full; using inline site records\n");
    return encoded;
}

// Decode a callback context. Returns NULL for a NULL context.
static const InstructionSite *site_view(const void *context, InstructionSite *storage) {
    uintptr_t value = (uintptr_t)context;
    if (!(value & 1)) return context;
    uint64_t encoded = (uint64_t)value;
    storage->pc = (uint64_t)((int64_t)encoded >> INLINE_SITE_PC_SHIFT);
    storage->tb_pc = storage->pc - ((encoded >> 2) & ((UINT64_C(1) << INLINE_SITE_OFFSET_BITS) - 1));
    storage->marker_mode = (int)((encoded >> 1) & 1);
    storage->next = storage->hash_next = NULL;
    return storage;
}

static void on_flush(plugin_id id, void *unused) {
    (void)id; (void)unused;
    if (pthread_mutex_lock(&instruction_sites_lock)) return;
    while (instruction_sites) {
        InstructionSite *site = instruction_sites;
        instruction_sites = site->next;
        free(site);
    }
    memset(instruction_site_buckets, 0, sizeof instruction_site_buckets);
    instruction_site_count = 0;
    pthread_mutex_unlock(&instruction_sites_lock);
}

typedef struct {
    uint64_t page;
    uint8_t backing[4096];
} ShadowPage;
static ShadowPage message_shadow[2], event_shadow[2];
// Only the partition owner changes shadows. Diagnostic callbacks on vCPUs
// sample the address separately to avoid racing the owner's struct update.
// This does not protect accesses to the guest page during a transition.
static _Atomic uint64_t published_message_page[2];
typedef struct {
    int enabled;
    uint64_t page;
    uint8_t backing[4096];
} AssistShadow;
static AssistShadow assist_shadow[2];

// Discover register handles from the API-v7 runtime descriptions. This test
// requires the record shape observed in the pinned QEMU 11.1.3 binary; the
// size check alone does not establish compatibility with another version.
static void on_vcpu_init(unsigned int vp, void *unused) {
    (void)unused;
    if (smp_probe && vp == 1) {
        GArray *array = qemu_plugin_get_registers();
        if (!array) return;
        unsigned int width = g_array_get_element_size(array);
        if (sizeof(uintptr_t) == 8 && width == 32 && array->len <= 1024) {
            for (unsigned int i = 0; i < array->len; i++) {
                const char *name = NULL; void *handle = NULL;
                const char *row = array->data + (size_t)i * width;
                memcpy(&handle, row, sizeof handle);
                memcpy(&name, row + sizeof handle, sizeof name);
                if (!name || !handle) continue;
                if (!strcmp(name, "rax")) secondary.rax = handle;
                else if (!strcmp(name, "rbx")) secondary.rbx = handle;
                else if (!strcmp(name, "rcx")) secondary.rcx = handle;
                else if (!strcmp(name, "rdx")) secondary.rdx = handle;
                else if (!strcmp(name, "cs")) secondary.cs = handle;
                else if (!strcmp(name, "cr0")) secondary.cr0 = handle;
                else if (!strcmp(name, "rip")) secondary.rip = handle;
                else if (!strcmp(name, "efer")) secondary.efer = handle;
            }
        }
        g_array_free(array, 1);
        qemu_plugin_outs(secondary.rax && secondary.rbx && secondary.rcx && secondary.rdx && secondary.cs && secondary.cr0 && secondary.rip
            ? "pouf experimental AP registers discovered\n" : "pouf experimental AP register discovery failed\n");
        return;
    }
    if (vp != 0) return;
    GArray *array = qemu_plugin_get_registers();
    if (!array) return;
    unsigned int width = g_array_get_element_size(array);
    if (sizeof(uintptr_t) == 8 && width == 32 && array->len <= 1024) {
        for (unsigned int i = 0; i < array->len; i++) {
            const char *name = NULL;
            void *handle = NULL;
            const char *row = array->data + (size_t)i * width;
            memcpy(&handle, row, sizeof handle);
            memcpy(&name, row + sizeof handle, sizeof name);
            if (!name || !handle) continue;
            if (strcmp(name, "rax") == 0) reg_rax = handle;
            else if (strcmp(name, "rbx") == 0) reg_rbx = handle;
            else if (strcmp(name, "rcx") == 0) reg_rcx = handle;
            else if (strcmp(name, "rdx") == 0) reg_rdx = handle;
            else if (strcmp(name, "rbp") == 0) reg_rbp = handle;
            else if (strcmp(name, "cs") == 0) reg_cs = handle;
            else if (strcmp(name, "cr0") == 0) reg_cr0 = handle;
            else if (strcmp(name, "rip") == 0) reg_rip = handle;
            else if (strcmp(name, "efer") == 0) reg_efer = handle;
        }
    }
    g_array_free(array, 1);
    if (reg_rax && reg_rcx && reg_rdx && (!page_mode || (reg_rbx && reg_cs && reg_cr0 && (!guest_mode || reg_rip))))
        qemu_plugin_outs("pouf guest registers discovered\n");
    else qemu_plugin_outs("pouf guest register discovery failed\n");
}

static int read_register(void *handle, uint64_t *value) {
    if (!handle) return -1;
    GByteArray *array = g_byte_array_new();
    int ok = qemu_plugin_read_register(handle, array);
    if (!ok || array->len == 0 || array->len > 8) { g_byte_array_unref(array); return -1; }
    *value = 0;
    for (unsigned i = 0; i < array->len; i++) *value |= (uint64_t)array->data[i] << (i * 8);
    g_byte_array_unref(array);
    return 0;
}
static int write_register(void *handle, uint64_t value) {
    if (!handle) return -1;
    uint8_t data[8];
    for (unsigned i = 0; i < 8; i++) data[i] = (uint8_t)(value >> (i * 8));
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, data, sizeof data);
    int ok = qemu_plugin_write_register(handle, array);
    g_byte_array_unref(array);
    return ok ? 0 : -1;
}

static uint64_t firmware_ram_end(void) {
    if (firmware_q35_split_ram) return UINT64_C(0x80000000);
    return (firmware_ram3072 || firmware_ram4096) ? UINT64_C(0xc0000000) : firmware_ram2048 ? UINT64_C(0x80000000) : firmware_ram1024 ? 0x40000000 : firmware_ram256 ? 0x10000000 : 0x4000000;
}

static uint64_t firmware_high_ram_end(void) {
    if (firmware_q35_split_ram && firmware_ram8192) return UINT64_C(0x280000000);
    if (firmware_q35_split_ram && firmware_ram6144) return UINT64_C(0x200000000);
    if (firmware_q35_split_ram && firmware_ram4096) return UINT64_C(0x180000000);
    if ((firmware_q35_split_ram && firmware_ram3072) || firmware_ram4096) return UINT64_C(0x140000000);
    return 0;
}

static int validate(void *unused, uint64_t addr, uint64_t size) {
    (void)unused;
    // The guest experiment is fixed to one vCPU and a selected RAM size;
    // exclude the legacy VGA/firmware hole. This is not a topology query.
    if (firmware_sec_mode) {
        if (addr <= 0xa0000 && size <= 0xa0000 - addr) return 0;
        uint64_t end = firmware_ram_end();
        uint64_t high_end = firmware_high_ram_end();
        if (high_end && addr >= UINT64_C(0x100000000) && addr <= high_end && size <= high_end - addr) return 0;
        return addr >= 0x100000 && addr <= end && size <= end - addr ? 0 : -1;
    }
    if (guest_mode && addr >= 0x100000 && addr <= 0x40000000 && size <= 0x40000000 - addr) return 0;
    if (addr >= 0x1000 && addr <= 0x6200 && size <= 0x6200 - addr) return 0;
    if (page_mode && addr >= 0x9000 && addr <= 0xc000 && size <= 0xc000 - addr) return 0;
    return -1;
}
// The 2 GiB x64 diagnostic maps low guest RAM linearly. The direct-I/O
// experiment is deliberately separate from the existing atomic-word mode.
// Callers must serialize device activity and honor guest buffer ownership.
// The lock excludes host callbacks during overlay changes; it does not stop
// guest vCPUs or other QEMU devices accessing the same memory.
static pthread_rwlock_t overlay_ram_lock = PTHREAD_RWLOCK_INITIALIZER;
// A failed rollback or ambiguous mediated write leaves guest contents unknown.
// The runner must stop, and later callbacks must not use that memory state.
static _Atomic int overlay_rollback_failed;
// Protected by overlay_ram_lock. Only the independent worker may reserve a
// mediated write; overlay transitions cannot replace any intersecting page
// until the acknowledgement arrives.
static int mediated_write_active;
static uint64_t mediated_write_start, mediated_write_end;
static int mediated_overlay_overlap(int enabled, uint64_t page) {
    return enabled && mediated_write_active && page < mediated_write_end &&
           mediated_write_start < page + 4096;
}
static int shared_ram_probe, shared_ram_io;
static uint8_t *shared_ram;
static size_t shared_ram_size;
static int shared_range(uint64_t addr, size_t size) {
    return shared_ram && addr <= shared_ram_size && size <= shared_ram_size - addr;
}
static int read_ram_unlocked(void *unused, uint64_t addr, uint8_t *dst, size_t size) {
    if (validate(unused, addr, size) != 0 || (size && !dst) || size > UINT_MAX) return -1;
    if (size == 0) return 0;
    if (shared_ram_io) {
        if (!shared_range(addr, size)) return -1;
        memcpy(dst, shared_ram + addr, size);
        return 0;
    }
    GByteArray *array = g_byte_array_new();
    int result = qemu_plugin_read_memory_hwaddr(addr, array, size);
    unsigned int len = array->len;
    uint8_t *data = g_byte_array_free(array, 0);
    if (result != 0 || !data || len != size) { if (data) g_free(data); return -1; }
    memcpy(dst, data, size);
    g_free(data);
    if (firmware_high_ram_end() && addr >= UINT64_C(0x100000000) && !high_ram_read_logged) {
        high_ram_read_logged = 1;
        qemu_plugin_outs("pouf guest high RAM read completed\n");
    }
    return 0;
}
// Executable overlay writes remain in vCPU context so QEMU observes code
// changes; direct writes to the shared file do not notify its translator.
static int write_ram_vcpu(void *unused, uint64_t addr, const uint8_t *src, size_t size) {
    if (validate(unused, addr, size) != 0 || (size && !src) || size > UINT_MAX) return -1;
    if (size == 0) return 0;
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, src, (unsigned int)size);
    int result = qemu_plugin_write_memory_hwaddr(addr, array);
    g_byte_array_unref(array);
    if (!result && firmware_high_ram_end() && addr >= UINT64_C(0x100000000) && !high_ram_write_logged) {
        high_ram_write_logged = 1;
        qemu_plugin_outs("pouf guest high RAM write completed\n");
    }
    return result == 0 ? 0 : -1;
}
static int write_ram_unlocked(void *unused, uint64_t addr, const uint8_t *src, size_t size) {
    if (validate(unused, addr, size) != 0 || (size && !src) || size > UINT_MAX) return -1;
    if (size == 0) return 0;
    if (shared_ram_io) {
        if (!shared_range(addr, size)) return -1;
        memcpy(shared_ram + addr, src, size);
        return 0;
    }
    return write_ram_vcpu(unused, addr, src, size);
}
static int read_ram(void *unused, uint64_t addr, uint8_t *dst, size_t size) {
    if (pthread_rwlock_rdlock(&overlay_ram_lock)) return -1;
    int rc = atomic_load(&overlay_rollback_failed) ? -1 : read_ram_unlocked(unused, addr, dst, size);
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}
static int write_ram(void *unused, uint64_t addr, const uint8_t *src, size_t size) {
    if (worker_memory_mode && on_worker_thread && size) {
        // Do not wait for qtest while holding a lock needed by vCPU callbacks.
        // An overlay touching the reserved range fails closed instead.
        if (validate(unused, addr, size) || !src || size > UINT_MAX ||
            size > (1u << 20) || addr > UINT64_MAX - size) return -1;
        if (pthread_rwlock_wrlock(&overlay_ram_lock)) return -1;
        if (atomic_load(&overlay_rollback_failed) || mediated_write_active) {
            pthread_rwlock_unlock(&overlay_ram_lock);
            return -1;
        }
        mediated_write_active = 1;
        mediated_write_start = addr;
        mediated_write_end = addr + size;
        pthread_rwlock_unlock(&overlay_ram_lock);
        int rc = worker_memory_transfer(addr, src, size);
        if (pthread_rwlock_wrlock(&overlay_ram_lock)) {
            failure("worker mediated RAM reservation lock failed");
            return -1;
        }
        mediated_write_active = 0;
        if (rc) atomic_store(&overlay_rollback_failed, 1);
        pthread_rwlock_unlock(&overlay_ram_lock);
        if (rc) failure("worker mediated RAM write failed");
        return rc;
    }
    if (pthread_rwlock_rdlock(&overlay_ram_lock)) return -1;
    int rc = atomic_load(&overlay_rollback_failed) ? -1 : write_ram_unlocked(unused, addr, src, size);
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}
// Two-vCPU, 2 GiB diagnostic only. The lock does not quiesce guest DMA.
static int shared_word(void *opaque, uint64_t addr) {
    return !(addr & 3) && !validate(opaque, addr, 4) &&
           shared_ram_size >= 4 && addr <= shared_ram_size - 4;
}
static int load32_unlocked(void *opaque, uint64_t addr, uint32_t *value) {
    if (!value) return -1;
    if (shared_ram) {
        if (!shared_word(opaque, addr)) return -1;
        *value = __atomic_load_n((uint32_t *)(void *)(shared_ram + addr), __ATOMIC_SEQ_CST);
        return 0;
    }
    uint8_t b[4];
    if ((addr & 3) || read_ram_unlocked(opaque, addr, b, sizeof b)) return -1;
    *value = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
    return 0;
}
static int store32_unlocked(void *opaque, uint64_t addr, uint32_t value) {
    if (shared_ram) {
        if (!shared_word(opaque, addr)) return -1;
        __atomic_store_n((uint32_t *)(void *)(shared_ram + addr), value, __ATOMIC_SEQ_CST);
        return 0;
    }
    uint8_t b[4] = {value, value >> 8, value >> 16, value >> 24};
    return (addr & 3) ? -1 : write_ram_unlocked(opaque, addr, b, sizeof b);
}
static int or32_unlocked(void *opaque, uint64_t addr, uint32_t mask, uint32_t *previous) {
    if (!previous) return -1;
    if (shared_ram) {
        if (!shared_word(opaque, addr)) return -1;
        *previous = __atomic_fetch_or((uint32_t *)(void *)(shared_ram + addr), mask, __ATOMIC_SEQ_CST);
        return 0;
    }
    // This read/modify/write is not atomic with respect to guest CPUs or DMA.
    // In particular, the optional SMP probe does not satisfy the SynIC memory
    // contract; it must not be used to claim reliable concurrent operation.
    if (load32_unlocked(opaque, addr, previous)) return -1;
    return store32_unlocked(opaque, addr, *previous | mask);
}

static int load32(void *opaque, uint64_t addr, uint32_t *value) {
    if (pthread_rwlock_rdlock(&overlay_ram_lock)) return -1;
    int rc = atomic_load(&overlay_rollback_failed) ? -1 : load32_unlocked(opaque, addr, value);
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}
static int store32(void *opaque, uint64_t addr, uint32_t value) {
    if (pthread_rwlock_rdlock(&overlay_ram_lock)) return -1;
    int rc = atomic_load(&overlay_rollback_failed) ? -1 : store32_unlocked(opaque, addr, value);
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}
static int or32(void *opaque, uint64_t addr, uint32_t mask, uint32_t *previous) {
    if (pthread_rwlock_rdlock(&overlay_ram_lock)) return -1;
    int rc = atomic_load(&overlay_rollback_failed) ? -1 : or32_unlocked(opaque, addr, mask, previous);
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}

typedef struct {
    uint64_t page;
    uint8_t before[4096];
    uint8_t after[4096];
} PageChange;

// Called with the write lock held. Continue restoring other pages even if one
// fails, but do not allow later callbacks to use the resulting unknown state.
static void rollback_overlay_page(uint64_t page, const uint8_t *data, int executable) {
    int rc = executable ? write_ram_vcpu(NULL, page, data, 4096)
                        : write_ram_unlocked(NULL, page, data, 4096);
    if (rc && !atomic_exchange(&overlay_rollback_failed, 1))
        failure("overlay rollback failed");
}

enum OverlayOwner { OVERLAY_SYNIC, OVERLAY_HYPERCALL, OVERLAY_ASSIST };

// Called with overlay_ram_lock held. The two SynIC roles of one VP are
// replaced atomically and may exchange pages; every other owner is distinct.
static int overlay_conflict(uint64_t page, enum OverlayOwner owner, uint32_t vp) {
    if (owner != OVERLAY_HYPERCALL && hypercall_page && hypercall_page == page)
        return 1;
    for (uint32_t i = 0; i < 2; i++) {
        if (!(owner == OVERLAY_SYNIC && i == vp) &&
            ((message_shadow[i].page && message_shadow[i].page == page) ||
             (event_shadow[i].page && event_shadow[i].page == page)))
            return 1;
        if (!(owner == OVERLAY_ASSIST && i == vp) &&
            assist_shadow[i].enabled && assist_shadow[i].page == page)
            return 1;
    }
    return 0;
}

// This swaps RAM contents, not QEMU mappings. The two-vCPU probe does not
// quiesce the other CPU or concurrent DMA, and it has no write protection;
// the per-VP shadows therefore do not make it a safe general VM frontend.
// Changes are prepared before publication; a failed write attempts rollback.
static int set_synic_pages_unlocked(void *opaque, uint32_t vp, uint64_t old_message,
                           uint64_t old_event, uint64_t new_message, uint64_t new_event) {
    (void)opaque;
    if (vp >= (smp_probe ? 2u : 1u) || message_shadow[vp].page != old_message || event_shadow[vp].page != old_event)
        return -1;
    if ((new_message && ((new_message & 4095) || validate(NULL, new_message, 4096))) ||
        (new_event && ((new_event & 4095) || validate(NULL, new_event, 4096))) ||
        (new_message && new_message == new_event) ||
        (new_message && overlay_conflict(new_message, OVERLAY_SYNIC, vp)) ||
        (new_event && overlay_conflict(new_event, OVERLAY_SYNIC, vp)))
        return POUF_PARTITION_BAD_REGISTER;
    if (old_message == new_message && old_event == new_event) return 0;
    if (mediated_overlay_overlap(old_message != 0, old_message) || mediated_overlay_overlap(old_event != 0, old_event) ||
        mediated_overlay_overlap(new_message != 0, new_message) || mediated_overlay_overlap(new_event != 0, new_event)) {
        failure("SynIC overlay overlaps an in-flight mediated write");
        return -1;
    }

    PageChange *changes = calloc(4, sizeof *changes);
    ShadowPage *next = calloc(2, sizeof *next);
    if (!changes || !next) { free(changes); free(next); return -1; }
    uint64_t addresses[] = {old_message, old_event, new_message, new_event};
    unsigned count = 0;
    int rc = -1;
    for (unsigned i = 0; i < 4; i++) {
        uint64_t page = addresses[i];
        if (!page) continue;
        unsigned j;
        for (j = 0; j < count && changes[j].page != page; j++) {}
        if (j != count) continue;
        changes[count].page = page;
        if (read_ram_unlocked(NULL, page, changes[count].before, 4096)) goto done;
        count++;
    }
    next[0].page = new_message;
    next[1].page = new_event;
    for (unsigned role = 0; role < 2; role++) {
        uint64_t page = next[role].page;
        if (!page) continue;
        if (page == message_shadow[vp].page) memcpy(next[role].backing, message_shadow[vp].backing, 4096);
        else if (page == event_shadow[vp].page) memcpy(next[role].backing, event_shadow[vp].backing, 4096);
        else {
            unsigned j;
            for (j = 0; j < count && changes[j].page != page; j++) {}
            if (j == count) goto done;
            memcpy(next[role].backing, changes[j].before, 4096);
        }
    }
    for (unsigned i = 0; i < count; i++) {
        uint64_t page = changes[i].page;
        if ((page == old_message && page == new_message) ||
            (page == old_event && page == new_event)) {
            memcpy(changes[i].after, changes[i].before, 4096);
        } else if (page == new_message || page == new_event) {
            memset(changes[i].after, 0, 4096);
        } else if (page == old_message) {
            memcpy(changes[i].after, message_shadow[vp].backing, 4096);
        } else if (page == old_event) {
            memcpy(changes[i].after, event_shadow[vp].backing, 4096);
        } else goto done;
    }
    for (unsigned i = 0; i < count; i++) {
        if (memcmp(changes[i].before, changes[i].after, 4096) == 0) continue;
        if (write_ram_unlocked(NULL, changes[i].page, changes[i].after, 4096)) {
            for (unsigned j = 0; j <= i; j++)
                rollback_overlay_page(changes[j].page, changes[j].before, 0);
            goto done;
        }
    }
    message_shadow[vp] = next[0];
    event_shadow[vp] = next[1];
    atomic_store_explicit(&published_message_page[vp], new_message, memory_order_release);
    qemu_plugin_outs("pouf SynIC page overlay updated\n");
    rc = 0;
done:
    free(changes);
    free(next);
    return rc;
}
static int set_synic_pages(void *opaque, uint32_t vp, uint64_t old_message,
                           uint64_t old_event, uint64_t new_message, uint64_t new_event) {
    if (pthread_rwlock_wrlock(&overlay_ram_lock)) return -1;
    int rc = atomic_load(&overlay_rollback_failed) ? -1 : set_synic_pages_unlocked(opaque, vp, old_message, old_event, new_message, new_event);
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}
static int inject(void *unused, uint32_t vp, uint8_t vector) {
    (void)unused; (void)vp; (void)vector;
    // This fixture expects only AutoEOI delivery.
    return -1;
}
static int inject_auto(void *unused, uint32_t vp, uint8_t vector) {
    (void)unused;
    if (vp >= (smp_probe ? 2u : 1u) || vector < 16) return -1;
    if (external_msi_mode && atomic_load(&external_msi_kernel))
        return external_msi_request(vp, vector);
    unsigned expected = 0, token = 0x100u | vector;
    if (!atomic_compare_exchange_strong(&pending_auto[vp], &expected, token)) return POUF_IO_AGAIN;
    uint64_t diagnostic_page = atomic_load_explicit(&published_message_page[0], memory_order_acquire);
    if (vp == 0 && firmware_timer_expire && vector == 0x40 && diagnostic_page) {
        uint8_t type[4];
        if (read_ram(NULL, diagnostic_page + 256, type, sizeof type) == 0 &&
            type[0] == 0x10 && type[1] == 0 && type[2] == 0 && type[3] == 0x80) {
            qemu_plugin_outs("pouf firmware synthetic timer message published to SINT1\n");
            if (!firmware_timer_deliver) _exit(94);
            firmware_timer_injected = 1;
        }
    }
    uint8_t b[] = {vector, 0, 0, 0};
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, b, sizeof b);
    int result = qemu_plugin_write_memory_hwaddr(UINT64_C(0xfee00000) | ((uint64_t)vp << 12), array);
    if (result != 0) atomic_compare_exchange_strong(&pending_auto[vp], &token, 0);
    g_byte_array_unref(array);
    if (result == 0) qemu_plugin_outs("pouf VMBus MSI delivered\n");
    return result == 0 ? 0 : -1;
}

// This controlled probe swaps contents only in its whitelisted RAM ranges. It
// does not enforce read-only guest writes or serialize concurrent DMA.
static int validate_overlay_page(void *opaque, uint64_t page) {
    (void)opaque;
    return page_mode && !(page & 4095) && (page == 0 || !validate(NULL, page, 4096))
        ? 0 : POUF_PARTITION_BAD_REGISTER;
}
static int set_hypercall_overlay_unlocked(void *opaque, int old_enabled, uint64_t old_gpa,
                                 int new_enabled, uint64_t new_gpa) {
    (void)opaque;
    if (!page_mode || (old_enabled && hypercall_page != old_gpa) ||
        (!old_enabled && hypercall_page != 0) ||
        (new_enabled && (!new_gpa || validate_overlay_page(NULL, new_gpa) ||
                         overlay_conflict(new_gpa, OVERLAY_HYPERCALL, 0))))
        return POUF_PARTITION_BAD_REGISTER;
    if (old_enabled && new_enabled && old_gpa == new_gpa) return 0;
    if (mediated_overlay_overlap(old_enabled, old_gpa) || mediated_overlay_overlap(new_enabled, new_gpa)) {
        failure("hypercall overlay overlaps an in-flight mediated write");
        return -1;
    }
    if (new_enabled) {
        // PUSHF; PUSH A; [INC A / REX NOP]; POP A; POPF; VMCALL; RET.
        // QEMU decodes the marker as two bytes in 64-bit code and one in
        // compatibility code. This experimental stub uses the guest stack.
        uint8_t image[4096] = {0x9c, 0x50, 0x40, 0x90, 0x58, 0x9d, 0x0f, 0x01, 0xc1, 0xc3};
        if (x2apic_mode) memcpy(image + 0x100, x2apic_trampoline, sizeof x2apic_trampoline);
        uint8_t new_backing[4096], old_contents[4096];
        if (read_ram_unlocked(NULL, new_gpa, new_backing, sizeof new_backing)) return -1;
        if (old_enabled && read_ram_unlocked(NULL, old_gpa, old_contents, sizeof old_contents)) return -1;
        if (old_enabled && write_ram_vcpu(NULL, old_gpa, hypercall_backing, sizeof hypercall_backing)) {
            rollback_overlay_page(old_gpa, old_contents, 1);
            return -1;
        }
        if (write_ram_vcpu(NULL, new_gpa, image, sizeof image)) {
            rollback_overlay_page(new_gpa, new_backing, 1);
            if (old_enabled) rollback_overlay_page(old_gpa, old_contents, 1);
            return -1;
        }
        memcpy(hypercall_backing, new_backing, sizeof hypercall_backing);
        atomic_fetch_add(&hypercall_overlay_epoch, 1);
        marker_valid = 0;
        secondary.marker_valid = 0;
        hypercall_vaddr = 0;
        hypercall_page = new_gpa;
        qemu_plugin_outs(old_enabled ? "pouf hypercall page moved\n" : "pouf hypercall page enabled\n");
    } else if (old_enabled) {
        uint8_t old_contents[4096];
        if (read_ram_unlocked(NULL, old_gpa, old_contents, sizeof old_contents)) return -1;
        if (write_ram_vcpu(NULL, old_gpa, hypercall_backing, sizeof hypercall_backing)) {
            rollback_overlay_page(old_gpa, old_contents, 1);
            return -1;
        }
        atomic_fetch_add(&hypercall_overlay_epoch, 1);
        marker_valid = 0;
        secondary.marker_valid = 0;
        hypercall_vaddr = 0;
        hypercall_page = 0;
        qemu_plugin_outs("pouf hypercall page restored\n");
    }
    return 0;
}
static int set_hypercall_overlay(void *opaque, int old_enabled, uint64_t old_gpa,
                                 int new_enabled, uint64_t new_gpa) {
    if (pthread_rwlock_wrlock(&overlay_ram_lock)) return -1;
    int rc = atomic_load(&overlay_rollback_failed) ? -1 : set_hypercall_overlay_unlocked(opaque, old_enabled, old_gpa, new_enabled, new_gpa);
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}
// Like the SynIC shadows, this fixture swaps RAM contents rather than QEMU
// mappings. It does not quiesce other VPs or DMA and is not a safe SMP overlay.
static int set_assist_overlay_unlocked(void *opaque, uint32_t vp, int old_enabled, uint64_t old_gpa,
                              int new_enabled, uint64_t new_gpa) {
    (void)opaque;
    if (vp >= (smp_probe ? 2u : 1u) || old_enabled != assist_shadow[vp].enabled ||
        (old_enabled && old_gpa != assist_shadow[vp].page) ||
        (new_enabled && (validate_overlay_page(NULL, new_gpa) ||
                         overlay_conflict(new_gpa, OVERLAY_ASSIST, vp)))) return POUF_PARTITION_BAD_REGISTER;
    if (old_enabled && new_enabled && old_gpa == new_gpa) return 0;
    if (mediated_overlay_overlap(old_enabled, old_gpa) || mediated_overlay_overlap(new_enabled, new_gpa)) {
        failure("assist overlay overlaps an in-flight mediated write");
        return -1;
    }
    uint8_t old_contents[4096], new_backing[4096], zero[4096] = {0};
    if (old_enabled && read_ram_unlocked(NULL, old_gpa, old_contents, sizeof old_contents)) return -1;
    if (new_enabled && read_ram_unlocked(NULL, new_gpa, new_backing, sizeof new_backing)) return -1;
    if (old_enabled && write_ram_unlocked(NULL, old_gpa, assist_shadow[vp].backing, sizeof old_contents)) {
        rollback_overlay_page(old_gpa, old_contents, 0);
        return -1;
    }
    if (new_enabled && write_ram_unlocked(NULL, new_gpa, zero, sizeof zero)) {
        rollback_overlay_page(new_gpa, new_backing, 0);
        if (old_enabled) rollback_overlay_page(old_gpa, old_contents, 0);
        return -1;
    }
    assist_shadow[vp].enabled = new_enabled;
    assist_shadow[vp].page = new_enabled ? new_gpa : 0;
    if (new_enabled) memcpy(assist_shadow[vp].backing, new_backing, sizeof new_backing);
    return 0;
}

static int set_assist_overlay(void *opaque, uint32_t vp, int old_enabled, uint64_t old_gpa,
                              int new_enabled, uint64_t new_gpa) {
    if (pthread_rwlock_wrlock(&overlay_ram_lock)) return -1;
    int rc = atomic_load(&overlay_rollback_failed) ? -1 : set_assist_overlay_unlocked(opaque, vp, old_enabled, old_gpa, new_enabled, new_gpa);
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}

static void finish_auto_eoi(unsigned vp, uint8_t vector) {
    if (firmware_continue) {
        if (vp == 0) last_pump_ns = 0;
        atomic_store(&timer_refresh_needed, 1);
        if (vp != 0 && idle_pump_mode && request_ap_wake())
            failure("AP interrupt retry wake request");
    }
    if (vp == 0 && firmware_timer_deliver && firmware_timer_injected && vector == 0x40) {
        firmware_timer_eoi = 1;
        qemu_plugin_outs("pouf firmware timer interrupt accepted\n");
    }
    qemu_plugin_outs("pouf VMBus auto EOI delivered\n");
}

static int retry_external_msi_acks(void) {
    for (unsigned vp = 0; vp < 2; vp++) {
        unsigned token = atomic_load(&pending_auto[vp]);
        if (!(token & EXTERNAL_MSI_ACK_PENDING)) continue;
        int result = external_msi_ack(vp, token);
        if (result == -2) continue;
        if (result != 1) {
            failure(result == -3 ? "external MSI acknowledgement token changed" :
                    "external MSI acknowledgement channel failed");
            return -1;
        }
        qemu_plugin_outs("pouf external MSI acknowledgement retried\n");
        finish_auto_eoi(vp, (uint8_t)token);
    }
    return 0;
}

static void on_interrupt(unsigned int vp, int type, uint64_t from, uint64_t to, void *unused) {
    (void)from; (void)unused;
    if (vp >= (smp_probe ? 2u : 1u) || type != 1) return;
    unsigned token;
    if (external_msi_mode) {
        // Do not observe a partially published external request, including
        // a send that is about to fail and roll back the pending token.
        if (pthread_mutex_lock(&external_msi_lock)) {
            failure("external MSI token lock failed");
            return;
        }
        token = atomic_load(&pending_auto[vp]);
        pthread_mutex_unlock(&external_msi_lock);
    } else token = atomic_load(&pending_auto[vp]);
    if (!token) return;
    if (token & EXTERNAL_MSI_ACK_PENDING) return;
    uint8_t pending_auto_vector = (uint8_t)token;
    if (x2apic_mode) {
        uint64_t physical;
        if (x2apic_trampoline_active || !hypercall_vaddr ||
            !qemu_plugin_translate_vaddr(hypercall_vaddr + 0x100, &physical) || physical != hypercall_page + 0x100)
            return;
        uint8_t args[9];
        for (unsigned i = 0; i < 8; i++) args[i] = (uint8_t)(to >> (8 * i));
        args[8] = pending_auto_vector;
        if (write_ram(NULL, hypercall_page + 0x180, args, sizeof args)) return;
        x2apic_trampoline_active = 1;
        x2apic_return_pc = to;
        qemu_plugin_outs("pouf x2 interrupt redirected\n");
        qemu_plugin_set_pc(hypercall_vaddr + 0x100);
    }
    int highest = -1;
    for (int bank = 7; bank >= 0; bank--) {
        GByteArray *array = g_byte_array_new();
        int result = qemu_plugin_read_memory_hwaddr(0xfee00100 + (uint64_t)bank * 16, array, 4);
        unsigned int len = array->len;
        uint8_t *data = g_byte_array_free(array, 0);
        if (result != 0 || !data || len != 4) { if (data) g_free(data); return; }
        uint32_t bits = (uint32_t)data[0] | (uint32_t)data[1] << 8 |
                        (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
        g_free(data);
        if (bits != 0) {
            for (int bit = 31; bit >= 0; bit--) {
                if (bits & ((uint32_t)1 << bit)) { highest = bank * 32 + bit; break; }
            }
            break;
        }
    }
    if (highest != pending_auto_vector) return;
    if (suppress_eoi) return;
    uint8_t zero[4] = {0};
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, zero, sizeof zero);
    int result = qemu_plugin_write_memory_hwaddr(0xfee000b0, array);
    g_byte_array_unref(array);
    if (result == 0) {
        if (external_msi_mode) {
            int acknowledged = external_msi_ack(vp, token);
            if (acknowledged == -2 && atomic_load(&worker_pump_active)) {
                unsigned deferred = token | EXTERNAL_MSI_ACK_PENDING;
                if (!atomic_compare_exchange_strong(&pending_auto[vp], &token, deferred))
                    failure("external MSI acknowledgement token changed");
                else qemu_plugin_outs("pouf external MSI acknowledgement deferred\n");
                return;
            }
            if (acknowledged < 0) {
                failure(acknowledged == -2 ? "external MSI acknowledgement socket full" :
                        acknowledged == -3 ? "external MSI acknowledgement token changed" :
                        "external MSI acknowledgement channel failed");
                return;
            }
            if (!acknowledged) atomic_compare_exchange_strong(&pending_auto[vp], &token, 0);
        } else atomic_compare_exchange_strong(&pending_auto[vp], &token, 0);
        finish_auto_eoi(vp, pending_auto_vector);
    }
}

// This fixture never pauses or migrates. A real backend needs a virtual clock
// that freezes when all VPs are suspended and remains monotonic across reset.
static int read_clock(void *opaque, uint64_t *ticks) {
    (void)opaque;
    static uint64_t start, last;
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    struct timespec now;
    if (pthread_mutex_lock(&lock)) return -1;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) {
        pthread_mutex_unlock(&lock);
        return -1;
    }
    uint64_t current = (uint64_t)now.tv_sec * 10000000 + (uint64_t)now.tv_nsec / 100;
    if (!start) start = current;
    if (current < start || last == UINT64_MAX) {
        pthread_mutex_unlock(&lock);
        return -1;
    }
    uint64_t value = current - start + 1;
    if (value <= last) value = last + 1;
    *ticks = last = value;
    pthread_mutex_unlock(&lock);
    return 0;
}

// Diagnostic single-vCPU host scheduler. It records the requested virtual
// clock deadline and dispatches from sampled execution/idle callbacks. It is
// not an independent host timer and cannot handle pause, SMP, or migration.
static int fixture_timer_arm(void *unused, uint64_t deadline, uint64_t token) {
    (void)unused;
    host_timer_deadline = deadline; host_timer_token = token; host_timer_armed = 1;
    if (timer_count_observed && !timer_deadline_logged) {
        timer_deadline_logged = 1;
        qemu_plugin_outs("pouf synthetic timer deadline scheduled\n");
    }
    return POUF_IO_OK;
}
static int fixture_timer_cancel(void *unused) {
    (void)unused; host_timer_armed = 0; return POUF_IO_OK;
}

// Experimental single-vCPU socket bridge. The runner's private network uses
// a big-endian length prefix. Only a complete frame is accepted from NetVSP;
// partial nonblocking writes remain owned by this bounded queue. The socket
// remains connected across channel close/reopen, like the shared Go backend.
typedef struct { uint8_t data[POUF_PARTITION_MAX_FRAME + 4]; size_t size, offset; } WireFrame;
typedef struct {
    int fd, active, failed, rx_discard;
    WireFrame tx[32]; unsigned head, count;
    uint8_t header[4], rx[POUF_PARTITION_MAX_FRAME];
    size_t header_used, rx_size, rx_used;
    uint64_t sent, received;
} GuestNetwork;
static GuestNetwork guest_net = {.fd = -1};

// A nonblocking pipe coalesces AP work requests while the BSP is inside its
// bounded idle callback. It cannot wake a BSP after that callback returns.
static int ap_wake_pipe[2] = {-1, -1};
static int ap_wake_read_logged;

static int init_ap_wake(void) {
    int fd[2];
    if (pipe(fd)) return -1;
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(fd[i], F_GETFL);
        int descriptor_flags = fcntl(fd[i], F_GETFD);
        if (flags < 0 || descriptor_flags < 0 ||
            fcntl(fd[i], F_SETFL, flags | O_NONBLOCK) ||
            fcntl(fd[i], F_SETFD, descriptor_flags | FD_CLOEXEC)) {
            close(fd[0]); close(fd[1]); return -1;
        }
    }
    ap_wake_pipe[0] = fd[0]; ap_wake_pipe[1] = fd[1];
    return 0;
}

static int request_ap_wake(void) {
    if (ap_wake_pipe[1] < 0) return -1;
    const uint8_t byte = 1;
    ssize_t n;
    do { n = write(ap_wake_pipe[1], &byte, 1); } while (n < 0 && errno == EINTR);
    return n == 1 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? 0 : -1;
}

// Wait only for work that the next partition tick can consume. In particular,
// polling POLLOUT for an empty queue would make an idle socket spin forever.
// The bounded timeout also leaves timers and other VM events time to progress.
static int wait_network(GuestNetwork *n, int timeout_ms) {
    struct pollfd pfd[2] = {{.fd = -1}, {.fd = ap_wake_pipe[0], .events = POLLIN}};
    if (n->active && !n->failed && n->fd >= 0) {
        pfd[0].fd = n->fd;
        pfd[0].events = POLLIN | (n->count ? POLLOUT : 0);
    }
    int result = poll(pfd, 2, timeout_ms);
    if (result < 0) return errno == EINTR ? 0 : -1;
    // The peer can disappear while NetVSP is blocked on guest receive
    // buffers. In that state the next tick may not call recv(), and treating
    // a persistent hangup as readiness would spin instead of failing the VM.
    if (pfd[0].revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    if (pfd[1].revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    if (pfd[1].revents & POLLIN) {
        uint8_t bytes[128];
        ssize_t count;
        do {
            count = read(ap_wake_pipe[0], bytes, sizeof bytes);
        } while (count < 0 && errno == EINTR);
        if (count == 0 || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) return -1;
        if (count > 0 && !ap_wake_read_logged) {
            ap_wake_read_logged = 1;
            qemu_plugin_outs("pouf experimental AP wake pipe consumed\n");
        }
    }
    return result;
}

// The partition pump schedules a maximum 10 ms poll. Network readiness can
// wake this wait sooner; a pending timer refresh or deadline must not wait for
// the poll interval. Round up to poll's millisecond resolution.
static int idle_wait_ms(int64_t remaining_ns, int timer_mode, int refresh,
                        int armed, uint64_t now_ticks, uint64_t deadline_ticks) {
    if (remaining_ns <= 0) return 0;
    int ms = remaining_ns >= INT64_C(10000000) ? 10 : (int)((remaining_ns + 999999) / 1000000);
    if (timer_mode) {
        if (refresh || !armed || deadline_ticks <= now_ticks) return 0;
        uint64_t ticks = deadline_ticks - now_ticks;
        int timer_ms = ticks >= 100000 ? 10 : (int)((ticks + 9999) / 10000);
        if (timer_ms < ms) ms = timer_ms;
    }
    return ms;
}

static int flush_network(GuestNetwork *n) {
    while (n->count) {
        WireFrame *frame = &n->tx[n->head];
        ssize_t written = send(n->fd, frame->data + frame->offset, frame->size - frame->offset, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR) continue;
        if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        if (written <= 0) { n->failed = 1; return -1; }
        frame->offset += (size_t)written;
        if (frame->offset == frame->size) { n->head = (n->head + 1) % 32; n->count--; }
    }
    return 0;
}
static int net_open(void *unused, void **lease) {
    (void)unused;
    GuestNetwork *n = &guest_net;
    if (n->active || n->failed) return -1;
    if (n->fd < 0) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "network.sock"};
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) || fcntl(fd, F_SETFL, O_NONBLOCK)) {
            close(fd); return -1;
        }
        n->fd = fd;
    }
    n->active = 1; *lease = n;
    qemu_plugin_outs("pouf NetVSP network opened\n");
    return 0;
}
static int net_send(void *lease, const uint8_t *data, size_t size) {
    GuestNetwork *n = lease;
    if (!n || !n->active || n->failed || size < 14 || size > POUF_PARTITION_MAX_FRAME) return -1;
    if (idle_arp_probe && size >= 34 && data[12] == 0x08 && data[13] == 0x00 &&
        data[26] == 10 && data[27] == 0 && data[28] == 2 && data[29] == 15)
        guest_ipv4_ready = 1;
    if (idle_arp_probe && idle_frame_sent && !idle_frame_answered && size >= 42 &&
        data[0] == 0x52 && data[1] == 0x54 && data[2] == 0 && data[3] == 0xff && data[4] == 0xee && data[5] == 0xdd &&
        data[12] == 0x08 && data[13] == 0x06 && data[20] == 0 && data[21] == 2 &&
        data[28] == 10 && data[29] == 0 && data[30] == 2 && data[31] == 15) {
        idle_frame_answered = 1;
        qemu_plugin_outs("pouf idle ARP reply received\n");
    }
    if (flush_network(n)) return -1;
    if (n->count == 32) return POUF_IO_AGAIN;
    WireFrame *frame = &n->tx[(n->head + n->count) % 32];
    frame->data[0] = (uint8_t)(size >> 24); frame->data[1] = (uint8_t)(size >> 16);
    frame->data[2] = (uint8_t)(size >> 8); frame->data[3] = (uint8_t)size;
    memcpy(frame->data + 4, data, size); frame->size = size + 4; frame->offset = 0; n->count++;
    if (flush_network(n)) return -1;
    if (!n->sent) qemu_plugin_outs("pouf NetVSP transmitted frame\n");
    n->sent++;
    if (n->sent <= 500) {
        char log[96];
        snprintf(log, sizeof log, "pouf NetVSP TX %llu ethertype=%02x%02x size=%zu\n",
                 (unsigned long long)n->sent, data[12], data[13], size);
        qemu_plugin_outs(log);
    }
    return POUF_IO_OK;
}
static int net_receive(void *lease, uint8_t *data, size_t capacity, size_t *size) {
    GuestNetwork *n = lease;
    if (!n || !n->active || n->failed || flush_network(n)) return -1;
    if (idle_arp_probe && idle_pump_mode && idle_callback_active && idle_ready_callbacks >= 3 &&
        idle_ready_start_ns && last_pump_ns - idle_ready_start_ns >= INT64_C(500000000) &&
        !idle_frame_sent && capacity >= 60) {
        // A synthetic ARP request tests packet delivery after the guest has
        // configured its address. The private sender exists only in this test.
        const uint8_t arp[] = {
            0xff,0xff,0xff,0xff,0xff,0xff, 0x52,0x54,0x00,0xff,0xee,0xdd, 0x08,0x06,
            0x00,0x01,0x08,0x00,0x06,0x04,0x00,0x01, 0x52,0x54,0x00,0xff,0xee,0xdd,
            10,0,2,99, 0,0,0,0,0,0, 10,0,2,15
        };
        memset(data, 0, 60);
        memcpy(data, arp, sizeof arp);
        *size = 60;
        idle_frame_sent = 1;
        qemu_plugin_outs("pouf delayed idle ARP request queued\n");
        return POUF_IO_OK;
    }
    if (!n->rx_discard && n->rx_size <= sizeof n->rx && n->rx_size > capacity) { n->failed = 1; return -1; }
    for (;;) {
        uint8_t *dst; size_t left;
        if (n->header_used < 4) { dst = n->header + n->header_used; left = 4 - n->header_used; }
        else if (n->rx_size > sizeof n->rx) {
            // Drain a bounded jumbo frame without retaining it. Returning
            // AGAIN after the drain limits work to one dropped frame per call.
            dst = n->rx; left = n->rx_size - n->rx_used;
            if (left > sizeof n->rx) left = sizeof n->rx;
        } else { dst = n->rx + n->rx_used; left = n->rx_size - n->rx_used; }
        ssize_t read_size = recv(n->fd, dst, left, 0);
        if (read_size < 0 && errno == EINTR) continue;
        if (read_size < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return POUF_IO_AGAIN;
        if (read_size <= 0) { n->failed = 1; return -1; }
        if (n->header_used < 4) {
            n->header_used += (size_t)read_size;
            if (n->header_used == 4) {
                n->rx_size = (size_t)n->header[0] << 24 | (size_t)n->header[1] << 16 |
                    (size_t)n->header[2] << 8 | n->header[3];
                if (n->rx_size < 14 || n->rx_size > 65535) { n->failed = 1; return -1; }
                // A frame larger than the current ABI's buffer cannot be
                // returned, but it must not break the network stream.
                if (n->rx_size <= sizeof n->rx && n->rx_size > capacity) n->rx_discard = 1;
            }
        } else {
            n->rx_used += (size_t)read_size;
            if (n->rx_used == n->rx_size) {
                if (n->rx_discard || n->rx_size > sizeof n->rx ||
                    (n->rx_size > POUF_PARTITION_MAX_FRAME_V1 &&
                     !((n->rx[12] == 0x81 && n->rx[13] == 0x00) ||
                       (n->rx[12] == 0x88 && n->rx[13] == 0xa8)))) {
                    n->header_used = n->rx_size = n->rx_used = 0;
                    n->rx_discard = 0;
                    return POUF_IO_AGAIN;
                }
                memcpy(data, n->rx, n->rx_size); *size = n->rx_size;
                n->header_used = n->rx_size = n->rx_used = 0;
                if (!n->received) qemu_plugin_outs("pouf NetVSP received frame\n");
                n->received++;
                if (n->received <= 500) {
                    char log[96];
                    snprintf(log, sizeof log, "pouf NetVSP RX %llu ethertype=%02x%02x size=%zu\n",
                             (unsigned long long)n->received, data[12], data[13], *size);
                    qemu_plugin_outs(log);
                }
                return POUF_IO_OK;
            }
        }
    }
}
static int net_close(void *lease) {
    GuestNetwork *n = lease;
    if (!n || !n->active || n->failed) return -1;
    if (flush_network(n)) return -1;
    // A frame whose header has already started belongs to the old lease.
    // Finish draining it after reopen to preserve the stream framing.
    if (n->header_used) n->rx_discard = 1;
    // The stream and its bounded transmit queue belong to the VM, not the
    // channel lease. Keep accepted frames across close so a backpressured
    // stream does not prevent a later channel open.
    n->active = 0;
    qemu_plugin_outs("pouf NetVSP network closed\n");
    return 0;
}

// A disposable, regular raw test disk; the runner creates it in a private
// temporary directory. A shared fd preserves the backing across channel opens.
typedef struct { int fd, active, discard; int64_t size; uint64_t reads, writes; } GuestDisk;
static GuestDisk guest_disk = {.fd = -1};
static GuestDisk guest_resource = {.fd = -1};
static int open_disk(GuestDisk *d, const char *env, const char *discard_env, void **lease, int64_t *capacity, uint32_t *readonly) {
    if (d->active) return -1;
    if (d->fd < 0) {
        const char *path = getenv(env);
        if (!path || !*path) return -1;
        int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return -1;
        struct stat info;
        if (fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size < 512 || (info.st_size & 511)) {
            close(fd); return -1;
        }
        d->fd = fd; d->size = info.st_size;
        const char *discard = getenv(discard_env);
        d->discard = discard && strcmp(discard, "1") == 0;
    }
    d->active = 1; *lease = d; *capacity = d->size; *readonly = 0;
    qemu_plugin_outs(d == &guest_resource ? "pouf StorVSP resource opened\n" : "pouf StorVSP disk opened\n");
    return 0;
}
static int disk_open(void *unused, void **lease, int64_t *capacity, uint32_t *readonly) {
    (void)unused;
    return open_disk(&guest_disk, "POUF_BOOT_HYPERV_DISK", "POUF_BOOT_HYPERV_DISK_DISCARD", lease, capacity, readonly);
}
static int resource_open(void *unused, void **lease, int64_t *capacity, uint32_t *readonly) {
    (void)unused;
    return open_disk(&guest_resource, "POUF_BOOT_HYPERV_RESOURCE", "POUF_BOOT_HYPERV_RESOURCE_DISCARD", lease, capacity, readonly);
}
static int disk_discard_supported(void *lease) {
    GuestDisk *d = lease;
    return d && d->active && d->discard ? 1 : 0;
}
static int disk_discard(void *lease, int64_t offset, int64_t length) {
    GuestDisk *d = lease;
    if (!disk_discard_supported(d) || offset < 0 || length <= 0 ||
        (offset & 511) || (length & 511) || offset > d->size || length > d->size - offset) return -1;
    /* Linux fallocate KEEP_SIZE | PUNCH_HOLE, on the runner's disposable file. */
    if (fallocate(d->fd, 0x01 | 0x02, offset, length)) return -1;
    qemu_plugin_outs(d == &guest_resource ? "pouf StorVSP resource discarded\n" : "pouf StorVSP disk discarded\n");
    return 0;
}
static int disk_io(GuestDisk *d, int64_t offset, uint8_t *data, size_t size, int writing) {
    if (!d || !d->active || offset < 0 || offset > d->size || size > (uint64_t)(d->size - offset)) return -1;
    size_t done = 0;
    while (done < size) {
        ssize_t count = writing ? pwrite(d->fd, data + done, size - done, offset + (int64_t)done)
                                : pread(d->fd, data + done, size - done, offset + (int64_t)done);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return -1;
        done += (size_t)count;
    }
    if (!writing && firmware_boot && d == &guest_disk && d->reads < 24) {
        char log[128];
        snprintf(log, sizeof log, "pouf firmware disk read offset=%lld size=%zu\n", (long long)offset, size);
        qemu_plugin_outs(log);
    }
    if (writing) {
        if (!d->writes++) qemu_plugin_outs(d == &guest_resource ? "pouf StorVSP resource written\n" : "pouf StorVSP disk written\n");
    } else if (!d->reads++) qemu_plugin_outs(d == &guest_resource ? "pouf StorVSP resource read\n" : "pouf StorVSP disk read\n");
    return 0;
}
static int disk_read(void *lease, int64_t offset, uint8_t *data, size_t size) {
    return disk_io(lease, offset, data, size, 0);
}
static int disk_write(void *lease, int64_t offset, const uint8_t *data, size_t size) {
    return disk_io(lease, offset, (uint8_t *)data, size, 1);
}
static int disk_flush(void *lease) {
    GuestDisk *d = lease;
    return d && d->active && fsync(d->fd) == 0 ? 0 : -1;
}
static int disk_close(void *lease) {
    GuestDisk *d = lease;
    if (!d || !d->active || fsync(d->fd)) return -1;
    d->active = 0; // fd remains owned by the fixture until process exit.
    qemu_plugin_outs(d == &guest_resource ? "pouf StorVSP resource closed\n" : "pouf StorVSP disk closed\n");
    return 0;
}

// Immutable provisioning media is a separate StorVSP controller. Keep its
// descriptor pinned across channel reopen; the owner removes it after QEMU exits.
static GuestDisk guest_optical = {.fd = -1};
static int optical_open(void *unused, void **lease, int64_t *capacity, uint32_t *readonly) {
    (void)unused;
    GuestDisk *d = &guest_optical;
    if (d->active) return -1;
    if (d->fd < 0) {
        const char *path = getenv("POUF_BOOT_HYPERV_OPTICAL");
        if (!path || !*path) return -1;
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return -1;
        struct stat info;
        if (fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size < 2048 || (info.st_size & 2047)) {
            close(fd); return -1;
        }
        d->fd = fd; d->size = info.st_size;
    }
    d->active = 1; *lease = d; *capacity = d->size; *readonly = 1;
    qemu_plugin_outs("pouf StorVSP optical opened\n");
    return 0;
}
static int optical_read(void *lease, int64_t offset, uint8_t *data, size_t size) {
    GuestDisk *d = lease;
    if (!d || !d->active || offset < 0 || offset > d->size || size > (uint64_t)(d->size - offset)) return -1;
    size_t done = 0;
    while (done < size) {
        ssize_t n = pread(d->fd, data + done, size - done, offset + (int64_t)done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    if (!d->reads++) qemu_plugin_outs("pouf StorVSP optical read\n");
    return 0;
}
static int optical_write(void *lease, int64_t offset, const uint8_t *data, size_t size) {
    (void)lease; (void)offset; (void)data; (void)size;
    return -1;
}
static int optical_flush(void *lease) {
    GuestDisk *d = lease;
    return d && d->active ? 0 : -1;
}
static int optical_close(void *lease) {
    GuestDisk *d = lease;
    if (!d || !d->active) return -1;
    d->active = 0;
    qemu_plugin_outs("pouf StorVSP optical closed\n");
    return 0;
}

// This diagnostic treats its running or halted VPs as wakeable. A real
// frontend must report VP scheduling and wakeability accurately.
static int probe_lazy_available(void *unused, uint32_t vp, uint32_t *available) {
    (void)unused;
    if (vp >= (smp_probe ? 2u : 1u) || !available) return -1;
    *available = 1;
    return 0;
}

static int ensure_partition(char *error, size_t capacity) {
    if (atomic_load_explicit(&partition, memory_order_acquire)) return 0;
    uint64_t created = 0;
    int timer_created = 0;
    PoufPartitionOps ops = {.abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof ops,
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject};
    uint8_t heartbeat[16] = {1};
    PoufPartitionDiskOps disk = {.abi_version = POUF_PARTITION_DISK_ABI_VERSION, .struct_size = sizeof disk,
        .open = disk_open, .read = disk_read, .write = disk_write, .flush = disk_flush, .close = disk_close,
        .discard_supported = disk_discard_supported, .discard = disk_discard};
    PoufPartitionDiskOps resource = {.abi_version = POUF_PARTITION_DISK_ABI_VERSION, .struct_size = sizeof resource,
        .open = resource_open, .read = disk_read, .write = disk_write, .flush = disk_flush, .close = disk_close,
        .discard_supported = disk_discard_supported, .discard = disk_discard};
    PoufPartitionDiskOps optical = {.abi_version = POUF_PARTITION_DISK_ABI_VERSION, .struct_size = sizeof optical,
        .open = optical_open, .read = optical_read, .write = optical_write, .flush = optical_flush, .close = optical_close};
    PoufPartitionNetOps net = {.abi_version = POUF_PARTITION_NET_ABI_VERSION, .struct_size = sizeof net,
        .open = net_open, .send = net_send, .receive = net_receive, .close = net_close};
    PoufPartitionDevices devices = {.abi_version = POUF_PARTITION_DEVICES_ABI_VERSION, .struct_size = sizeof devices};
    if (disk_mode) {
        static const char serial[] = "POUF-TEST-DISK";
        devices.disk_ops = &disk; devices.disk_id[0] = 2;
        devices.disk_serial = serial; devices.disk_serial_size = sizeof serial - 1;
        if (resource_mode) {
            const uint8_t id[16] = {0,0,0,0,0,0,0x22,0x22,0x33,0x33,0x12,0x34,0x56,0x78,0x9a,0xbc};
            memcpy(devices.disk_id, id, sizeof id);
        }
    }
    if (resource_mode) {
        static const char serial[] = "POUF-RESOURCE";
        const uint8_t id[16] = {0,0,0,0,1,0,0x22,0x22,0x33,0x33,0x12,0x34,0x56,0x78,0x9a,0xbc};
        devices.resource_ops = &resource;
        memcpy(devices.resource_id, id, sizeof id);
        devices.resource_serial = serial; devices.resource_serial_size = sizeof serial - 1;
    }
    if (network_mode) {
        devices.net_ops = &net; devices.net_id[0] = 3;
        uint8_t mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
        memcpy(devices.mac, mac, sizeof mac);
    }
    if (optical_mode) {
        static const char serial[] = "POUF-OVF";
        devices.optical_ops = &optical; devices.optical_id[0] = 4;
        devices.optical_serial = serial; devices.optical_serial_size = sizeof serial - 1;
    }
    if (kvp_mode) devices.enable_kvp = 1;
    PoufPartitionX64Ops cpu = {.abi_version = POUF_PARTITION_X64_ABI_VERSION, .struct_size = sizeof cpu,
        .validate_page = validate_overlay_page, .hypercall_overlay = set_hypercall_overlay, .assist_overlay = set_assist_overlay};
    PoufPartitionAutoEOIOps automatic = {.abi_version = POUF_PARTITION_AUTO_EOI_ABI_VERSION,
        .struct_size = sizeof automatic, .inject = inject_auto};
    PoufPartitionSynICOverlayOps pages = {.abi_version = POUF_PARTITION_SYNIC_OVERLAY_ABI_VERSION,
        .struct_size = sizeof pages, .set_pages = set_synic_pages};
    PoufPartitionReferenceClockOps clock = {.abi_version = POUF_PARTITION_REFERENCE_CLOCK_ABI_VERSION,
        .struct_size = sizeof clock, .read = read_clock};
    if (firmware_timer_probe) {
        PoufPartitionLazyTimerOps lazy = {.abi_version = POUF_PARTITION_LAZY_TIMER_ABI_VERSION,
            .struct_size = sizeof lazy, .available = probe_lazy_available};
        if (shutdown_mode) {
            created = PoufPartitionCreateWithX64Services(&ops, NULL, smp_probe ? 2 : 1, heartbeat, &devices,
                &cpu, NULL, &automatic, NULL, &clock, NULL, &pages, NULL, &lazy, NULL, timesync_mode, error, capacity);
        } else if (timesync_mode) {
            created = PoufPartitionCreateWithX64TimeSync(&ops, NULL, smp_probe ? 2 : 1, heartbeat, &devices,
                &cpu, NULL, &automatic, NULL, &clock, NULL, &pages, NULL, &lazy, NULL, error, capacity);
        } else {
            created = PoufPartitionCreateWithX64LazyTimers(&ops, NULL, smp_probe ? 2 : 1, heartbeat, &devices,
                &cpu, NULL, &automatic, NULL, &clock, NULL, &pages, NULL, &lazy, NULL, error, capacity);
        }
    } else {
        created = PoufPartitionCreateWithX64SynIC(&ops, NULL, smp_probe ? 2 : 1, heartbeat, &devices,
            &cpu, NULL, &automatic, NULL, page_mode ? &clock : NULL, NULL, 0, &pages, NULL, error, capacity);
    }
    if (!created) return -1;
    if (firmware_no_synic) {
        uint64_t control = UINT64_MAX;
        if (PoufPartitionReadMSR(created, 1, 0, 0x40000080, &control, error, capacity) || control != 0) {
            snprintf(error, capacity, "SynIC control reset state"); goto init_failed;
        }
        qemu_plugin_outs("pouf diagnostic SynIC control starts disabled\n");
    }
    if (firmware_timer_expire && !firmware_no_synic) {
        // Controlled fixture input, not the architectural reset state. The
        // unmodified firmware did not enable SCONTROL before waiting for VMBus.
        if (PoufPartitionWriteMSR(created, 1, 0, 0x40000080, 1, error, capacity)) goto init_failed;
        qemu_plugin_outs("pouf diagnostic pre-enabled SynIC control\n");
    }
    if (firmware_timer_probe) {
        PoufPartitionTimerPumpOps timer = {.abi_version = POUF_PARTITION_TIMER_PUMP_ABI_VERSION,
            .struct_size = sizeof timer, .arm = fixture_timer_arm, .cancel = fixture_timer_cancel};
        struct timespec ts;
        if (clock_gettime(CLOCK_MONOTONIC, &ts) ||
            PoufPartitionTimerPumpCreate(created, 1, 100000, 10000, &timer, NULL, error, capacity)) goto init_failed;
        timer_created = 1;
        if (PoufPartitionTimerPumpResume(created, (int64_t)ts.tv_sec * INT64_C(1000000000) + ts.tv_nsec, error, capacity)) goto init_failed;
    }
    atomic_store_explicit(&partition, created, memory_order_release);
    return 0;
init_failed:
    // Preserve the original initialization error while releasing any handles
    // created before publication. Cleanup errors cannot make this usable.
    {
        char cleanup_error[256] = {0};
        uint32_t closed = 0;
        if (timer_created) (void)PoufPartitionTimerPumpClose(created, &closed, cleanup_error, sizeof cleanup_error);
        (void)PoufPartitionClose(created, cleanup_error, sizeof cleanup_error);
    }
    return -1;
}

static void failure(const char *error) {
    // The runner cancels the VM as soon as it sees the marker. Submit the
    // reason with it so cancellation cannot intervene between output calls.
    char message[1024];
    int prefix = snprintf(message, sizeof message, "pouf VMBus probe failed: ");
    snprintf(message + prefix, sizeof message - (size_t)prefix, "%.990s\n", error ? error : "unknown error");
    // Keep the reason on the marker's line; it may quote guest-derived text.
    for (char *c = message + prefix; *c; c++)
        if ((*c == '\n' && c[1]) || *c == '\r') *c = ' ';
    qemu_plugin_outs(message);
    if (firmware_sec_mode) _exit(91);
}

// Run a single set/delete probe only after KVP negotiation. Requests are
// asynchronous: the vCPU owner continues ticking the partition between polls.
static int kvp_probe_step(void) {
    if (!kvp_probe_mode || !kvp_active_logged || kvp_probe_stage == 4) return 0;
    char error[256] = {0};
    if (kvp_probe_stage == 0 || kvp_probe_stage == 2) {
        char *key = getenv("POUF_BOOT_HYPERV_KVP_KEY");
        char *value = getenv("POUF_BOOT_HYPERV_KVP_VALUE");
        size_t key_size = key ? strnlen(key, 4097) : 0;
        size_t value_size = value ? strnlen(value, 4097) : 0;
        if (!key_size || key_size > 4096 || !value || value_size > 4096) {
            failure("invalid KVP probe input"); return -1;
        }
        uint32_t op = kvp_probe_stage == 0 ? POUF_KVP_SET : POUF_KVP_DELETE;
        if (PoufPartitionKVPBegin(partition, 1, op, key, key_size,
                op == POUF_KVP_SET ? value : NULL, op == POUF_KVP_SET ? value_size : 0,
                &kvp_probe_token, error, sizeof error)) {
            failure(error); return -1;
        }
        kvp_probe_stage++;
    } else {
        uint32_t complete = 0;
        if (PoufPartitionKVPPoll(partition, kvp_probe_token, &complete, error, sizeof error)) {
            failure(error); return -1;
        }
        if (complete) {
            kvp_probe_stage++;
            if (kvp_probe_stage == 4) qemu_plugin_outs("pouf KVP set and delete acknowledged\n");
        }
    }
    return 0;
}

// A sampled translated-block callback runs on this fixture's single vCPU
// thread. It is not an idle timer: no progress is guaranteed while the vCPU
// is halted, paused, or executing fewer than the sampling threshold blocks.
static int pump_partition(int force) {
    if (!partition || pump_failed) return pump_failed ? -1 : 0;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) { failure("pump clock"); pump_failed = 1; return -1; }
    int64_t ns = (int64_t)now.tv_sec * INT64_C(1000000000) + now.tv_nsec;
    char error[256] = {0};
    if (firmware_timer_probe) {
        uint64_t reference = 0;
        // A secondary timer write can race with this pump. Consume the
        // refresh request before entering the partition so a later request
        // cannot be erased by this callback.
        int refresh = atomic_exchange(&timer_refresh_needed, 0);
        if (!force && !refresh) {
            if (!host_timer_armed || read_clock(NULL, &reference)) {
                failure("timer scheduler state"); pump_failed = 1; return -1;
            }
            if (reference < host_timer_deadline) return 0;
            uint32_t current = 0;
            if (PoufPartitionTimerPumpWake(partition, host_timer_token, ns, &current, error, sizeof error) || !current) {
                failure(error[0] ? error : "stale timer callback"); pump_failed = 1; return -1;
            }
            if (timer_count_observed && !timer_callback_logged) {
                timer_callback_logged = 1;
                qemu_plugin_outs("pouf synthetic timer host callback dispatched\n");
            }
            if (firmware_no_synic && timer_count_observed) {
                uint64_t control = 0, deadline = 0, now_ticks = 0;
                uint32_t armed = 0;
                if (PoufPartitionReadMSR(partition, 1, 0, 0x40000080, &control, error, sizeof error) ||
                    PoufPartitionTimerDeadline(partition, 1, &deadline, &armed, error, sizeof error) ||
                    read_clock(NULL, &now_ticks)) {
                    failure(error[0] ? error : "disabled SynIC timer query"); pump_failed = 1; return -1;
                }
                if (control == 0 && armed && now_ticks >= deadline) {
                    qemu_plugin_outs("pouf diagnostic timer due while SynIC disabled\n");
                    _exit(106);
                }
            }
        } else {
            if (PoufPartitionTimerPumpRefresh(partition, ns, error, sizeof error)) {
                failure(error); pump_failed = 1; return -1;
            }
        }
    } else {
        if (!force && ns - last_pump_ns < INT64_C(10000000)) return 0;
        if (PoufPartitionTick(partition, 1, ns, error, sizeof error)) {
            failure(error); pump_failed = 1; return -1;
        }
    }
    last_pump_ns = ns;
    uint64_t heartbeat[4];
    if (PoufPartitionHeartbeatSnapshot(partition, 1, heartbeat, error, sizeof error)) {
        failure(error); pump_failed = 1; return -1;
    }
    if (heartbeat_delay_probe && !heartbeat_delay_done && heartbeat[1] && heartbeat[3] &&
        heartbeat[2] == heartbeat[3] + 2) {
        heartbeat_delay_done = 1;
        qemu_plugin_outs("pouf heartbeat test delaying guest\n");
        struct timespec delay = {6, 0};
        while (nanosleep(&delay, &delay)) {
            if (errno != EINTR) { failure("heartbeat test delay"); pump_failed = 1; return -1; }
        }
    }
    if (heartbeat_delay_probe && heartbeat_delay_done && heartbeat[3] && !heartbeat[1] && !heartbeat_timeout_logged) {
        heartbeat_timeout_logged = 1;
        qemu_plugin_outs("pouf heartbeat test observed timeout\n");
    }
    if (heartbeat_delay_probe && heartbeat_timeout_logged && heartbeat[1] && !heartbeat_recovery_logged) {
        heartbeat_recovery_logged = 1;
        qemu_plugin_outs("pouf heartbeat test observed recovery\n");
    }
    if (kvp_mode && !kvp_active_logged) {
        uint64_t kvp[5];
        if (PoufPartitionKVPSnapshot(partition, 1, kvp, error, sizeof error)) {
            failure(error); pump_failed = 1; return -1;
        }
        if (kvp[2] && kvp[1]) {
            kvp_active_logged = 1;
            qemu_plugin_outs("pouf KVP negotiation completed\n");
        }
    }
    if (timesync_mode && !timesync_reply_logged) {
        uint64_t sync[5];
        if (PoufPartitionTimeSyncSnapshot(partition, 1, sync, error, sizeof error)) {
            failure(error); pump_failed = 1; return -1;
        }
        if (sync[1] && sync[4]) {
            timesync_reply_logged = 1;
            qemu_plugin_outs("pouf time synchronization reply received\n");
        }
    }
    if (shutdown_mode) {
        uint64_t state[5];
        if (PoufPartitionShutdownSnapshot(partition, 1, state, error, sizeof error)) {
            failure(error); pump_failed = 1; return -1;
        }
        if (!shutdown_negotiated_logged && state[1] && state[2]) {
            shutdown_negotiated_logged = 1;
            qemu_plugin_outs("pouf shutdown service negotiated\n");
        }
        if (shutdown_request_mode && !shutdown_requested && state[2]) {
            if (access("shutdown.request", F_OK) == 0) {
                if (PoufPartitionShutdownRequest(partition, 1, error, sizeof error)) {
                    failure(error); pump_failed = 1; return -1;
                }
                shutdown_requested = 1;
                qemu_plugin_outs("pouf shutdown request queued\n");
            } else if (errno != ENOENT) {
                failure("shutdown request check"); pump_failed = 1; return -1;
            }
        }
        if (shutdown_requested && !shutdown_ack_logged && state[4]) {
            shutdown_ack_logged = 1;
            qemu_plugin_outs("pouf shutdown request acknowledged\n");
        }
    }
    if (kvp_probe_step()) { pump_failed = 1; return -1; }
    if (heartbeat[1] && heartbeat[3] > heartbeat_replies_logged) {
        heartbeat_replies_logged = heartbeat[3];
        char log[120];
        snprintf(log, sizeof log, "pouf guest heartbeat replies=%llu monotonic_ns=%lld\n", (unsigned long long)heartbeat[3], (long long)ns);
        qemu_plugin_outs(log);
        if (heartbeat[3] == 1) {
            qemu_plugin_outs("pouf guest heartbeat reply verified\n");
            if (firmware_netbsd && !firmware_netbsd_install) _exit(98);
        }
    }
    return 0;
}

#ifndef POUF_WORKER_PUMP_STEP
#define POUF_WORKER_PUMP_STEP pump_partition
#endif
static void *worker_pump_main(void *unused) {
    (void)unused;
    on_worker_thread = 1;
    struct timespec delay = {0, 1000000};
    while (!atomic_load(&worker_pump_stop)) {
        if (retry_external_msi_acks()) break;
        if (POUF_WORKER_PUMP_STEP(1)) break;
        nanosleep(&delay, NULL);
    }
    return NULL;
}

static void worker_pump_exit(plugin_id id, void *unused) {
    (void)id; (void)unused;
    if (atomic_load(&worker_pump_active)) {
        atomic_store(&worker_pump_stop, 1);
        pthread_join(worker_pump_thread, NULL);
        atomic_store(&worker_pump_active, 0);
    }
}

static void on_guest_block(unsigned int vp, void *unused) {
    uint64_t block_pc = (uint64_t)(uintptr_t)unused;
    if (vp == 0 && external_msi_mode && high_x86_address(block_pc) &&
        !atomic_exchange(&external_msi_kernel, 1)) {
        qemu_plugin_outs("pouf experimental external MSI kernel routing enabled\n");
        if (worker_pump_mode) {
            atomic_store(&worker_pump_active, 1);
            if (pthread_create(&worker_pump_thread, NULL, worker_pump_main, NULL)) {
                atomic_store(&worker_pump_active, 0);
                failure("external MSI worker creation failed");
                return;
            }
            qemu_plugin_outs("pouf experimental independent VMBus pump enabled\n");
        }
    }
    // Keep the target slot protected until execution has actually reached the
    // original interrupt entry. An NMI can arrive during the helper epilogue.
    // Check the runtime TB start as well: QEMU can reuse a translation at a
    // different virtual address from its translation-time address.
    if (vp == 0 && x2apic_trampoline_active && block_pc == x2apic_return_pc) {
        uint64_t runtime_pc;
        if (!read_register(reg_rip, &runtime_pc) && runtime_pc == x2apic_return_pc) {
            x2apic_trampoline_active = 0;
            x2apic_return_pc = 0;
        }
    }
    if (vp == 0 && firmware_boot && !firmware_efi_exit && !firmware_netbsd && !firmware_linux && !firmware_guest && firmware_event_seen) {
        qemu_plugin_outs("pouf firmware continued after event log callback\n");
        _exit(96);
    }
    uint64_t diagnostic_page = atomic_load_explicit(&published_message_page[0], memory_order_acquire);
    if (vp == 0 && firmware_timer_deliver && firmware_timer_eoi && diagnostic_page) {
        uint8_t type[4];
        if (read_ram(NULL, diagnostic_page + 256, type, sizeof type) == 0 &&
            type[0] == 0 && type[1] == 0 && type[2] == 0 && type[3] == 0) {
            qemu_plugin_outs("pouf firmware consumed synthetic timer message\n");
            if (!firmware_continue) _exit(95);
            firmware_timer_eoi = 0;
            firmware_timer_injected = 0;
        }
    }
    if (atomic_load(&worker_pump_active) || vp != 0 || !partition || (++sampled_blocks & 0x3fff)) return;
    (void)pump_partition(0);
}

// Diagnostic only: for at most 100 ms, pump on the vCPU's idle callback and
// return as soon as a VMBus interrupt is queued. This intentionally delays
// other VM events while the callback runs. It does not handle an event that
// arrives after the bounded interval or provide pause/reset semantics.
static void guest_idle_with_pump(unsigned int vp, int (*pump)(int)) {
    if (atomic_load(&worker_pump_active) || vp != 0 || !partition || pump_failed) return;
    struct timespec start, now, delay = {0, 1000000};
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return;
    int64_t start_ns = (int64_t)start.tv_sec * INT64_C(1000000000) + start.tv_nsec;
    if (idle_arp_probe && guest_ipv4_ready && !idle_frame_sent) {
        if (!idle_ready_start_ns) idle_ready_start_ns = start_ns;
        idle_ready_callbacks++;
    }
    int64_t deadline = start_ns + INT64_C(100000000);
    do {
        unsigned pending_before = atomic_load(&pending_auto[0]);
        idle_callback_active = 1;
        int result = pump(0);
        idle_callback_active = 0;
        if (result) return;
        if (atomic_load(&pending_auto[0])) {
            if (!pending_before) qemu_plugin_outs("pouf idle pump delivered VMBus MSI\n");
            return;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return;
        int64_t remaining = deadline - ((int64_t)now.tv_sec * INT64_C(1000000000) + now.tv_nsec);
        if (remaining <= 0) break;
        uint64_t reference = 0;
        if (firmware_timer_probe && host_timer_armed && !timer_refresh_needed && read_clock(NULL, &reference)) {
            failure("idle timer clock"); pump_failed = 1; return;
        }
        int timeout = idle_wait_ms(remaining, firmware_timer_probe, timer_refresh_needed,
                                   host_timer_armed, reference, host_timer_deadline);
        int ready = wait_network(&guest_net, timeout);
        if (ready < 0) { failure("network readiness poll"); pump_failed = 1; return; }
        if (ready) {
            // Network arrival or send-buffer availability must bypass the
            // ordinary timer throttle. Limit retries if VMBus backpressure
            // leaves the socket readable or writable without progress.
            idle_callback_active = 1;
            result = pump(1);
            idle_callback_active = 0;
            if (result) return;
            if (atomic_load(&pending_auto[0])) {
                qemu_plugin_outs("pouf idle pump delivered VMBus MSI\n");
                return;
            }
            nanosleep(&delay, NULL);
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return;
    } while ((int64_t)now.tv_sec * INT64_C(1000000000) + now.tv_nsec < deadline);
}

static void on_guest_idle(unsigned int vp, void *unused) {
    (void)unused;
    guest_idle_with_pump(vp, pump_partition);
}

// Plugin RIP may be the start of the currently executing translated block.
// Preserve the existing flat user-mode handling. For supervisor code, only
// adjust a high canonical address in active long mode after verifying that
// both aliases translate to the same instruction. Other execution modes use
// the translation-time PC; this does not identify arbitrary segment bases.
static uint64_t instruction_pc(const InstructionSite *site, uint64_t rip, uint64_t cr0,
                               uint64_t cs, void *efer_handle) {
    if (static_instruction_pc || !(cr0 & 1)) return site->pc;
    uint64_t current = rip + (site->pc - site->tb_pc);
    if ((cs & 3) == 3) return current;
    uint64_t efer, translated, original;
    if ((cs & 3) == 0 && (cr0 & UINT64_C(0x80000000)) &&
        high_x86_address(current) &&
        !read_register(efer_handle, &efer) && (efer & UINT64_C(0x400)) &&
        qemu_plugin_translate_vaddr(current, &translated) &&
        qemu_plugin_translate_vaddr(site->pc, &original) && translated == original)
        return current;
    return site->pc;
}

// Guest-mode instruction sites carry translation and block addresses. The
// small non-guest fixtures retain their direct next-PC context.
static int guest_next_pc(unsigned int vp, void *context, unsigned length, uint64_t *next) {
    if (!guest_mode) {
        *next = (uint64_t)(uintptr_t)context;
        return 0;
    }
    InstructionSite storage;
    const InstructionSite *site = site_view(context, &storage);
    void *cs_handle = vp == 0 ? reg_cs : secondary.cs;
    void *cr0_handle = vp == 0 ? reg_cr0 : secondary.cr0;
    void *rip_handle = vp == 0 ? reg_rip : secondary.rip;
    void *efer_handle = vp == 0 ? reg_efer : secondary.efer;
    uint64_t cs, cr0, rip;
    if (!site || read_register(cs_handle, &cs) || read_register(cr0_handle, &cr0) ||
        read_register(rip_handle, &rip)) return -1;
    *next = instruction_pc(site, rip, cr0, cs, efer_handle) + length;
    return 0;
}

// In the tested real-mode AP path, plugin translation addresses are linear
// but set_pc consumes the segment-relative IP. Only convert when the current
// TB and register values agree with a conventional CS base; leave unusual
// hidden segment state and wraparound to the existing bounded fallback.
static uint64_t real_mode_resume(const InstructionSite *site, uint64_t rip,
                                 uint64_t cs, uint64_t linear_next) {
    uint64_t base = (cs & UINT64_C(0xffff)) << 4;
    if (!site || rip > UINT64_C(0xffff) || site->tb_pc != base + rip ||
        site->pc < site->tb_pc || linear_next < site->pc ||
        linear_next < base || linear_next - base > UINT64_C(0xffff))
        return linear_next;
    return linear_next - base;
}

static uint64_t secondary_resume(void *continuation, uint64_t cr0, uint64_t cs,
                                 uint64_t next) {
    uint64_t rip;
    InstructionSite storage;
    if (guest_mode && !(cr0 & 1) && !read_register(secondary.rip, &rip))
        return real_mode_resume(site_view(continuation, &storage), rip, cs, next);
    return next;
}

static void on_secondary_cpuid(void *continuation) {
    uint64_t leaf, cs, cr0, rip;
    if (read_register(secondary.rax, &leaf) || (uint32_t)leaf < 0x40000000 || (uint32_t)leaf > 0x400000ff) return;
    if (!partition) { failure("AP CPUID before partition initialization"); return; }
    char error[256] = {0};
    uint32_t out[4];
    if (PoufPartitionX64CPUID(partition, 1, 1, (uint32_t)leaf, out, error, sizeof error)) {
        failure(error[0] ? error : "AP CPUID"); return;
    }
    if (firmware_timer_probe && (uint32_t)leaf == 0x40000003) out[0] |= 8;
    if (write_register(secondary.rax, out[0]) || write_register(secondary.rbx, out[1]) ||
        write_register(secondary.rcx, out[2]) || write_register(secondary.rdx, out[3])) {
        failure("AP CPUID register write"); return;
    }
    InstructionSite storage;
    const InstructionSite *site = site_view(continuation, &storage);
    if (!site || read_register(secondary.cs, &cs) || read_register(secondary.cr0, &cr0) ||
        read_register(secondary.rip, &rip)) {
        failure("AP CPUID current PC read"); return;
    }
    uint64_t next = instruction_pc(site, rip, cr0, cs, secondary.efer) + 2;
    if (guest_mode && !(cr0 & 1)) next = real_mode_resume(site, rip, cs, next);
    qemu_plugin_set_pc(next);
}

static void on_cpuid(unsigned int vp, void *continuation) {
    if (smp_probe && vp == 1) {
        on_secondary_cpuid(continuation);
        return;
    }
    uint64_t leaf;
    if (vp != 0 || read_register(reg_rax, &leaf)) return;
    if ((uint32_t)leaf < 0x40000000 || (uint32_t)leaf > 0x400000ff) return;
    char error[256] = {0};
    uint32_t out[4];
    if (ensure_partition(error, sizeof error) ||
        PoufPartitionX64CPUID(partition, 1, vp, (uint32_t)leaf, out, error, sizeof error)) {
        failure(error); return;
    }
    // Diagnostic fault injection: timer capability is forced only for this
    // fixture; the timer modes progressively allow arming and delivery.
    if (firmware_timer_probe && (uint32_t)leaf == 0x40000003) out[0] |= 8;
    if (write_register(reg_rax, out[0]) || write_register(reg_rbx, out[1]) ||
        write_register(reg_rcx, out[2]) || write_register(reg_rdx, out[3])) {
        failure(error); return;
    }
    char log[160];
    uint64_t next;
    if (guest_mode) {
        InstructionSite storage;
        const InstructionSite *site = site_view(continuation, &storage);
        uint64_t cs, cr0, rip;
        if (!site || read_register(reg_cs, &cs) || read_register(reg_cr0, &cr0) || read_register(reg_rip, &rip)) {
            failure("CPUID current PC read"); return;
        }
        uint64_t adjusted = instruction_pc(site, rip, cr0, cs, reg_efer);
        if (adjusted != site->pc) {
            snprintf(log, sizeof log, "pouf CPUID reused translation pc=%llx current=%llx\n",
                     (unsigned long long)site->pc, (unsigned long long)adjusted);
            qemu_plugin_outs(log);
        }
        next = adjusted + 2;
    } else {
        next = (uint64_t)(uintptr_t)continuation;
    }
    snprintf(log, sizeof log, "pouf guest CPUID leaf=%08x\n", (unsigned)(uint32_t)leaf);
    qemu_plugin_outs(log);
    qemu_plugin_set_pc(next);
}

static void on_secondary_rdmsr(void *continuation) {
    uint64_t reg, cr0, cs, value, next;
    // Guest OS ID and hypercall configuration are partition-wide, but reads
    // can originate on either VP. The partition serializes these accesses.
    if (!partition || read_register(secondary.rcx, &reg) ||
        ((uint32_t)reg != 0x40000020 && !((uint32_t)reg >= 0x40000000 && (uint32_t)reg <= 0x40000002) && (uint32_t)reg != 0x40000073 &&
         !((uint32_t)reg >= 0x40000080 && (uint32_t)reg <= 0x40000084) &&
         !((uint32_t)reg >= 0x40000090 && (uint32_t)reg <= 0x4000009f) &&
         !(firmware_timer_probe && (uint32_t)reg >= 0x400000b0 && (uint32_t)reg <= 0x400000b7))) return;
    if (read_register(secondary.cr0, &cr0) || read_register(secondary.cs, &cs) ||
        ((cr0 & 1) && (cs & 3))) return;
    if (guest_next_pc(1, continuation, 2, &next)) { failure("AP RDMSR current PC read"); return; }
    char error[256] = {0};
    if (PoufPartitionReadMSR(partition, 1, 1, (uint32_t)reg, &value, error, sizeof error) ||
        write_register(secondary.rax, (uint32_t)value) || write_register(secondary.rdx, value >> 32)) {
        failure(error[0] ? error : "AP reference MSR read");
        return;
    }
    next = secondary_resume(continuation, cr0, cs, next);
    qemu_plugin_set_pc(next);
}

static void on_secondary_wrmsr(void *continuation) {
    uint64_t reg, cr0, cs, rax, rdx, next;
    if (!partition || read_register(secondary.rcx, &reg) ||
        !((page_mode && ((uint32_t)reg == 0x40000000 || (uint32_t)reg == 0x40000001)) ||
          (uint32_t)reg == 0x40000073 || (uint32_t)reg == 0x40000080 || (uint32_t)reg == 0x40000082 ||
          (uint32_t)reg == 0x40000083 || (uint32_t)reg == 0x40000084 ||
          ((uint32_t)reg >= 0x40000090 && (uint32_t)reg <= 0x4000009f) ||
          (firmware_timer_probe && (uint32_t)reg >= 0x400000b0 && (uint32_t)reg <= 0x400000b7))) return;
    if (read_register(secondary.cr0, &cr0) || read_register(secondary.cs, &cs) ||
        ((cr0 & 1) && (cs & 3))) return;
    if (guest_next_pc(1, continuation, 2, &next)) { failure("AP WRMSR current PC read"); return; }
    if (read_register(secondary.rax, &rax) || read_register(secondary.rdx, &rdx)) {
        failure("AP SynIC register read");
        return;
    }
    char error[256] = {0};
    uint64_t value = ((uint64_t)(uint32_t)rdx << 32) | (uint32_t)rax;
    if (PoufPartitionWriteMSR(partition, 1, 1, (uint32_t)reg, value, error, sizeof error)) {
        failure(error[0] ? error : "AP SynIC MSR write");
        return;
    }
    if (firmware_timer_probe) atomic_store(&timer_refresh_needed, 1);
    // SynIC writes can also unblock VMBus work when synthetic timers are
    // disabled. Wake an active idle poll in either mode.
    if (idle_pump_mode && request_ap_wake()) failure("AP MSR refresh wake request");
    next = secondary_resume(continuation, cr0, cs, next);
    qemu_plugin_set_pc(next);
}

static void on_rdmsr(unsigned int vp, void *continuation) {
    if (smp_probe && vp == 1) {
        on_secondary_rdmsr(continuation);
        return;
    }
    uint64_t rcx, cr0, cs, value, next;
    if (vp != 0 || read_register(reg_rcx, &rcx)) return;
    uint32_t reg = (uint32_t)rcx;
    if (reg == 0x40000073 && !page_mode) return;
    if (firmware_timer_probe && reg >= 0x400000b0 && reg <= 0x400000b7) {
        if (read_register(reg_cr0, &cr0) || read_register(reg_cs, &cs) ||
            ((cr0 & 1) && (cs & 3))) return;
        if (guest_next_pc(0, continuation, 2, &next)) { failure("timer RDMSR current PC read"); return; }
        char error[256] = {0};
        if (ensure_partition(error, sizeof error) || PoufPartitionReadMSR(partition, 1, vp, reg, &value, error, sizeof error) ||
            write_register(reg_rax, (uint32_t)value) || write_register(reg_rdx, value >> 32)) {
            failure(error[0] ? error : "timer read");
            return;
        }
        qemu_plugin_outs("pouf synthetic timer read completed\n");
        qemu_plugin_set_pc(next);
        return;
    }
    if (!(reg <= 0x40000002 && reg >= 0x40000000) && reg != 0x40000020 && reg != 0x40000073 &&
        !(reg >= 0x40000080 && reg <= 0x40000084) &&
        !(reg >= 0x40000090 && reg <= 0x4000009f)) return;
    if (read_register(reg_cr0, &cr0) || read_register(reg_cs, &cs) ||
        ((cr0 & 1) && (cs & 3))) return;
    if (guest_next_pc(0, continuation, 2, &next)) { failure("RDMSR current PC read"); return; }
    char error[256] = {0};
    if (ensure_partition(error, sizeof error) ||
        PoufPartitionReadMSR(partition, 1, vp, (uint32_t)rcx, &value, error, sizeof error) ||
        write_register(reg_rax, (uint32_t)value) || write_register(reg_rdx, value >> 32)) {
        failure(error); return;
    }
    char log[80];
    if (!guest_mode || reg != 0x40000020) {
        snprintf(log, sizeof log, "pouf guest RDMSR reg=%08x\n", reg);
        qemu_plugin_outs(log);
    }
    qemu_plugin_set_pc(next);
}

static void on_wrmsr(unsigned int vp, void *continuation) {
    if (smp_probe && vp == 1) {
        on_secondary_wrmsr(continuation);
        return;
    }
    if (vp != 0) return;
    uint64_t rax, rcx, rdx, next;
    if (read_register(reg_rax, &rax) || read_register(reg_rcx, &rcx) || read_register(reg_rdx, &rdx)) {
        failure("register read");
        return;
    }
    uint32_t reg = (uint32_t)rcx;
    if (reg == 0x40000073 && !page_mode) return;
    if (firmware_timer_probe && reg >= 0x400000b0 && reg <= 0x400000b7) {
        uint64_t cr0, cs;
        if (read_register(reg_cr0, &cr0) || read_register(reg_cs, &cs) ||
            ((cr0 & 1) && (cs & 3))) return;
        if (guest_next_pc(0, continuation, 2, &next)) { failure("timer WRMSR current PC read"); return; }
        char log[128];
        uint64_t value = ((uint64_t)(uint32_t)rdx << 32) | (uint32_t)rax;
        // Permit only the observed firmware configuration. The expiration
        // modes additionally permit its observed count.
        if (!firmware_linux && !firmware_guest && value != 0 && !(reg == 0x400000b0 && value == 0x1000e) &&
            !(firmware_timer_expire && reg == 0x400000b1 && value == 0x186a0)) {
            snprintf(log, sizeof log, "pouf synthetic timer WRMSR blocked reg=%08x value=%llx\n", reg, (unsigned long long)value);
            qemu_plugin_outs(log);
            _exit(93);
        }
        char error[256] = {0};
        uint64_t after = UINT64_MAX;
        if (ensure_partition(error, sizeof error) || PoufPartitionWriteMSR(partition, 1, vp, reg, value, error, sizeof error) ||
            PoufPartitionReadMSR(partition, 1, vp, reg, &after, error, sizeof error) || (!firmware_linux && !firmware_guest && after != value)) {
            failure(error[0] ? error : "timer zero readback");
            return;
        }
        timer_refresh_needed = 1; // Timer writes may move the next deadline earlier.
        if (reg == 0x400000b1 && value != 0) timer_count_observed = 1;
        snprintf(log, sizeof log, "pouf synthetic timer safe write committed reg=%08x value=%llx\n", reg, (unsigned long long)value);
        qemu_plugin_outs(log);
        qemu_plugin_set_pc(next);
        return;
    }
    if (reg != 0x40000073 && reg != 0x40000080 && reg != 0x40000082 && reg != 0x40000083 &&
        reg != 0x40000084 && !(page_mode && reg >= 0x40000090 && reg <= 0x4000009f) &&
        reg != 0x40000092 &&
        !(page_mode && (reg == 0x40000000 || reg == 0x40000001))) return;
    if (page_mode) {
        uint64_t cr0, cs;
        if (read_register(reg_cr0, &cr0) || read_register(reg_cs, &cs)) { failure("privilege read"); return; }
        if ((cr0 & 1) && (cs & 3)) return;
    }
    if (guest_next_pc(0, continuation, 2, &next)) { failure("WRMSR current PC read"); return; }
    char error[256] = {0};
    uint64_t value = ((uint64_t)(uint32_t)rdx << 32) | (uint32_t)rax;
    if (ensure_partition(error, sizeof error) ||
        PoufPartitionWriteMSR(partition, 1, 0, reg, value, error, sizeof error)) {
        failure(error);
        return;
    }
    if (firmware_timer_probe) timer_refresh_needed = 1;
    char log[100];
    snprintf(log, sizeof log, "pouf guest WRMSR reg=%08x value=%llx\n", reg, (unsigned long long)value);
    qemu_plugin_outs(log);
    qemu_plugin_set_pc(next);
}

// The marker is valid only for the active page and current vCPU. Its decoder
// length distinguishes 64-bit and legacy decoding without guessing CS.L from
// a selector. This fixture uses the guest stack and does not handle arbitrary
// virtual aliases, concurrent page remapping or interrupted runs.
static void on_mode_marker(unsigned int vp, void *encoded) {
    if (vp >= (smp_probe ? 2u : 1u)) return;
    if (vp == 0) marker_valid = 0;
    else secondary.marker_valid = 0;
    uint64_t marker;
    int mode;
    if (guest_mode) {
        InstructionSite storage;
        const InstructionSite *site = site_view(encoded, &storage);
        if (!site || guest_next_pc(vp, encoded, 0, &marker)) return;
        mode = site->marker_mode;
    } else {
        marker = (uint64_t)(uintptr_t)encoded & ~UINT64_C(1);
        mode = (int)((uintptr_t)encoded & 1);
    }
    // Translation must run in vCPU context, outside the overlay lock. Recheck
    // its page and epoch under the lock before publishing: a concurrent page
    // move must not resurrect a marker invalidated by that transition.
    uint64_t epoch = atomic_load(&hypercall_overlay_epoch);
    uint64_t page = atomic_load(&hypercall_page), gpa;
    if (!page || !qemu_plugin_translate_vaddr(marker, &gpa) || gpa != page + 2) return;
    if (pthread_rwlock_rdlock(&overlay_ram_lock)) return;
    if (!atomic_load(&overlay_rollback_failed) && page == atomic_load(&hypercall_page) &&
        epoch == atomic_load(&hypercall_overlay_epoch)) {
        if (vp == 1) {
            secondary.marker_mode = mode;
            secondary.marker_valid = 1;
        } else {
            marker_mode = mode;
            marker_valid = 1;
        }
    }
    pthread_rwlock_unlock(&overlay_ram_lock);
}

// The high canonical supervisor address is usable only in active long mode.
// This bounded fallback handles a missing marker (for example, after a nested
// hypercall) while the caller still verifies the active hypercall-page GPA.
static int high_supervisor_hypercall(unsigned int vp, uint64_t pc, uint64_t cr0, uint64_t cs) {
    uint64_t efer;
    void *handle = vp == 0 ? reg_efer : secondary.efer;
    return guest_mode && (cr0 & UINT64_C(0x80000001)) == UINT64_C(0x80000001) &&
           (cs & 3) == 0 && high_x86_address(pc) &&
           !read_register(handle, &efer) && (efer & UINT64_C(0x400));
}

// Translation and register reads happen outside this lock. Consume the mode
// marker only if the translated page still belongs to the same transition.
// This does not keep the mapping stable after the lock is released.
static int consume_hypercall_mode(unsigned int vp, uint64_t page, uint64_t epoch,
                                  uint64_t pc, int fallback, int *long_mode, int *inferred) {
    if (pthread_rwlock_rdlock(&overlay_ram_lock)) return -1;
    int rc = -1;
    if (!atomic_load(&overlay_rollback_failed) && page == atomic_load(&hypercall_page) &&
        epoch == atomic_load(&hypercall_overlay_epoch)) {
        _Atomic int *valid = vp == 0 ? &marker_valid : &secondary.marker_valid;
        int marked = atomic_exchange(valid, 0);
        if (marked || fallback) {
            *inferred = !marked;
            *long_mode = marked ? (vp == 0 ? marker_mode : secondary.marker_mode) : 1;
            if (vp == 0 && x2apic_mode && *long_mode) hypercall_vaddr = pc - 6;
            rc = 0;
        }
    }
    pthread_rwlock_unlock(&overlay_ram_lock);
    return rc;
}

static void on_secondary_hypercall(void *continuation) {
    uint64_t gpa, cr0, cs, next, regs[4] = {0};
    if (guest_next_pc(1, continuation, 3, &next)) { failure("AP hypercall current PC read"); return; }
    uint64_t pc = next - 3;
    uint64_t epoch = atomic_load(&hypercall_overlay_epoch), page = atomic_load(&hypercall_page);
    if (!page || !qemu_plugin_translate_vaddr(pc, &gpa) || gpa != page + 6 ||
        read_register(secondary.cr0, &cr0) || read_register(secondary.cs, &cs)) return;
    int fallback = !secondary.marker_valid && high_supervisor_hypercall(1, pc, cr0, cs);
    int inferred, long_mode;
    if (consume_hypercall_mode(1, page, epoch, pc, fallback, &long_mode, &inferred)) return;
    if (inferred) qemu_plugin_outs("pouf high-half hypercall mode inferred\n");
    if (read_register(secondary.rax, &regs[0]) || read_register(secondary.rbx, &regs[1]) ||
        read_register(secondary.rcx, &regs[2]) || read_register(secondary.rdx, &regs[3])) {
        failure("AP hypercall registers"); return;
    }
    char error[256] = {0};
    int result = PoufPartitionExecuteX86Registers(partition, 1, 1, (cr0 & 1) != 0,
        (uint32_t)(cs & 3), long_mode, regs, error, sizeof error);
    if (result || write_register(secondary.rax, (uint16_t)regs[0]) ||
        (!long_mode && write_register(secondary.rdx, 0))) {
        failure(error[0] ? error : "AP hypercall"); return;
    }
    // SignalEvent only queues work; the BSP pump must tick the partition to
    // drain it. Do not pump on this AP while the shared scheduler is unsafe.
    if (firmware_timer_probe) atomic_store(&timer_refresh_needed, 1);
    if (idle_pump_mode && request_ap_wake()) failure("AP idle wake request");
    qemu_plugin_outs("pouf experimental AP hypercall completed\n");
    qemu_plugin_set_pc(next);
}

static void on_hypercall(unsigned int vp, void *continuation) {
    if (smp_probe && vp == 1 && partition && guest_mode && page_mode) {
        on_secondary_hypercall(continuation);
        return;
    }
    if (vp != 0 || !partition || (!guest_mode && stage >= 2)) return;
    uint64_t control, input, next, regs[4] = {0}, cr0 = 0, cs = 0;
    if (guest_next_pc(0, continuation, 3, &next)) { failure("hypercall current PC read"); return; }
    int long_mode = 0;
    if (page_mode) {
        uint64_t gpa;
        uint64_t pc = next - 3;
        uint64_t epoch = atomic_load(&hypercall_overlay_epoch), page = atomic_load(&hypercall_page);
        if (!page || !qemu_plugin_translate_vaddr(pc, &gpa) || gpa != page + 6 ||
            read_register(reg_cr0, &cr0) || read_register(reg_cs, &cs)) return;
        int fallback = !marker_valid && high_supervisor_hypercall(0, pc, cr0, cs);
        int inferred;
        if (consume_hypercall_mode(0, page, epoch, pc, fallback, &long_mode, &inferred)) return;
        if (inferred) qemu_plugin_outs("pouf high-half hypercall mode inferred\n");
        if (force_32_mode) long_mode = 0;
        qemu_plugin_outs(long_mode ? "pouf fixture caller mode=64\n" : "pouf fixture caller mode=32\n");
        if (read_register(reg_rax, &regs[0]) || read_register(reg_rbx, &regs[1]) ||
            read_register(reg_rcx, &regs[2]) || read_register(reg_rdx, &regs[3])) {
            failure("hypercall register read"); return;
        }
        control = long_mode ? regs[2] : ((uint64_t)(uint32_t)regs[3] << 32) | (uint32_t)regs[0];
        input = long_mode ? regs[3] : ((uint64_t)(uint32_t)regs[1] << 32) | (uint32_t)regs[2];
    } else if (read_register(reg_rcx, &control) || read_register(reg_rdx, &input)) {
        // Legacy real-mode probe uses a synthetic, non-ABI register contract.
        failure("hypercall register read"); return;
    }
    char error[256] = {0};
    uint16_t status = 0xffff;
    int result;
    if (page_mode) {
        result = PoufPartitionExecuteX86Registers(partition, 1, 0, (cr0 & 1) != 0,
            (uint32_t)(cs & 3), long_mode, regs, error, sizeof error);
        if (result == 0) status = (uint16_t)regs[0];
        if (result == POUF_PARTITION_BAD_INSTRUCTION) {
            char log[80];
            snprintf(log, sizeof log, "pouf hypercall rejected protected=%u cpl=%u\n",
                     (unsigned)((cr0 & 1) != 0), (unsigned)(cs & 3));
            qemu_plugin_outs(log);
            return;
        }
        if (result == 0) qemu_plugin_outs("pouf hypercall accepted protected=1 cpl=0\n");
    } else {
        result = PoufPartitionHypercall(partition, 1, 0, control, input, &status, error, sizeof error);
    }
    int pump_result = 0;
    if (!result) {
        if (guest_mode && atomic_load(&worker_pump_active)) {
            // The worker owns all ticks after handoff. A concurrent tick
            // could reach the serialized partition with an older timestamp.
            atomic_store(&timer_refresh_needed, 1);
        } else {
            pump_result = guest_mode ? pump_partition(1) : PoufPartitionTick(partition, 1, 0, error, sizeof error);
        }
    }
    if (result || pump_result || write_register(reg_rax, status) ||
        (page_mode && !long_mode && write_register(reg_rdx, 0))) {
        failure(error);
        return;
    }
    char log[128];
    snprintf(log, sizeof log, "pouf guest hypercall control=%llx input=%llx status=%x\n",
             (unsigned long long)control, (unsigned long long)input, (unsigned)status);
    qemu_plugin_outs(log);
    if (status == 0) stage++;
    qemu_plugin_set_pc(next);
}

static void on_x2_ack(unsigned int vp, void *encoded) {
    uint64_t pc = (uint64_t)(uintptr_t)encoded, physical;
    if (vp != 0 || !x2apic_trampoline_active || !hypercall_page ||
        !qemu_plugin_translate_vaddr(pc, &physical) || physical < hypercall_page + 0x100 || physical >= hypercall_page + 0x180)
        return;
    atomic_store(&pending_auto[0], 0);
    if (firmware_continue) {
        // Like the xAPIC AutoEOI path, retry queued SINTs immediately after
        // the guest trampoline releases the single injection slot.
        last_pump_ns = 0;
        atomic_store(&timer_refresh_needed, 1);
    }
    qemu_plugin_outs("pouf x2 VMBus auto EOI delivered\n");
}

// This bounded real-mode fixture traps only 32-bit IN/OUT at its boot-sector
// addresses. It is not a general x86 instruction or I/O-port frontend.
static int64_t firmware_now(void *unused) {
    (void)unused;
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now)) return 0;
    return (int64_t)now.tv_sec * INT64_C(1000000000) + now.tv_nsec;
}
static int firmware_unavailable(void *unused) { (void)unused; return -1; }
static int firmware_finalize(void *unused, uint32_t bits) { (void)unused; (void)bits; return -1; }
static int firmware_address(void *unused, uint64_t gpa) {
    (void)unused;
    if (!firmware_boot) return -1;
    char log[96];
    snprintf(log, sizeof log, "pouf diagnostic accepted firmware event log gpa=%#llx\n", (unsigned long long)gpa);
    qemu_plugin_outs(log);
    firmware_event_seen = 1;
    return 0;
}
// Guest-derived firmware text is printed only as complete lines that start
// with this prefix, each in a single output call. The runner never treats a
// prefixed line as evidence, so the text cannot forge a plugin marker, and a
// partial line cannot join a marker that another thread prints.
#define FIRMWARE_LOG_PREFIX "pouf firmware log: "
typedef struct {
    char text[sizeof FIRMWARE_LOG_PREFIX + 160];
    size_t length;
} FirmwareLogLine;
static void firmware_log_flush(FirmwareLogLine *line) {
    if (line->length == 0) return;
    line->text[line->length] = '\n';
    line->text[line->length + 1] = 0;
    qemu_plugin_outs(line->text);
    line->length = 0;
}
static void firmware_log_text(FirmwareLogLine *line, const uint8_t *text, size_t length) {
    for (size_t i = 0; i < length; i++) {
        unsigned char c = text[i];
        if (c == '\n') {
            if (line->length == 0) {
                memcpy(line->text, FIRMWARE_LOG_PREFIX, sizeof FIRMWARE_LOG_PREFIX - 1);
                line->length = sizeof FIRMWARE_LOG_PREFIX - 1;
            }
            firmware_log_flush(line);
            continue;
        }
        if (c == '\r') continue;
        if (line->length == 0) {
            memcpy(line->text, FIRMWARE_LOG_PREFIX, sizeof FIRMWARE_LOG_PREFIX - 1);
            line->length = sizeof FIRMWARE_LOG_PREFIX - 1;
        }
        line->text[line->length++] = (c == '\t' || (c >= 32 && c < 127)) ? (char)c : '.';
        // Wrap long lines; the continuation carries the prefix again.
        if (line->length == sizeof line->text - 2) firmware_log_flush(line);
    }
}
// Decode only bounded diagnostic text for this single-vCPU experiment.
// Format: Microsoft mu_plus AdvLoggerPkg/Include/AdvancedLoggerInternal.h,
// BSD-2-Clause-Patent. The host still fails the callback after recording it.
static void dump_firmware_diagnostics(uint64_t gpa) {
    char log[256];
    snprintf(log, sizeof log, "pouf firmware diagnostics GPA=%#llx\n", (unsigned long long)gpa);
    qemu_plugin_outs(log);
    FirmwareLogLine line = {.length = 0};
    uint8_t header[32];
    if (read_ram(NULL, gpa, header, sizeof header) || memcmp(header, "ALOG", 4)) return;
    uint32_t start = (uint32_t)header[12] | (uint32_t)header[13] << 8 | (uint32_t)header[14] << 16 | (uint32_t)header[15] << 24;
    uint32_t end = (uint32_t)header[20] | (uint32_t)header[21] << 8 | (uint32_t)header[22] << 16 | (uint32_t)header[23] << 24;
    uint32_t size = (uint32_t)header[28] | (uint32_t)header[29] << 8 | (uint32_t)header[30] << 16 | (uint32_t)header[31] << 24;
    if (start < sizeof header || end < start || end > 4 * 1024 * 1024 || end - start > size) return;
    uint8_t *data = malloc(end - start ? end - start : 1);
    if (!data) return;
    if (read_ram(NULL, gpa + start, data, end - start)) { free(data); return; }
    size_t offset = 0, printed = 0, total = end - start;
    while (offset + 18 <= total && printed < 65536) {
        uint8_t *entry = data + offset;
        size_t remain = total - offset, text_offset, length;
        if (!memcmp(entry, "ALMS", 4)) {
            text_offset = 18;
            length = (size_t)entry[16] | (size_t)entry[17] << 8;
        } else if (remain >= 24 && !memcmp(entry, "ALM2", 4) && entry[4] == 2) {
            length = (size_t)entry[20] | (size_t)entry[21] << 8;
            text_offset = (size_t)entry[22] | (size_t)entry[23] << 8;
            if (text_offset < 24) break;
        } else break;
        if (text_offset > remain || length > remain - text_offset) break;
        if (total > 65536 && offset < total - 65536) {
            offset += (text_offset + length + 7) & ~(size_t)7;
            continue;
        }
        size_t n = length < sizeof log - 1 ? length : sizeof log - 1;
        if (n > 65536 - printed) n = 65536 - printed;
        firmware_log_text(&line, entry + text_offset, n);
        printed += n;
        offset += (text_offset + length + 7) & ~(size_t)7;
    }
    firmware_log_flush(&line);
    free(data);
}
static int firmware_diagnostics(void *unused, uint64_t gpa) {
    (void)unused;
    dump_firmware_diagnostics(gpa);
    return firmware_boot ? 0 : -1;
}
static int ensure_firmware(char *error, size_t capacity) {
    if (firmware_device) return 0;
    PoufPartitionOps memory = {.abi_version = POUF_PARTITION_ABI_VERSION, .struct_size = sizeof memory,
        .validate = validate, .read = read_ram, .write = write_ram,
        .load32 = load32, .store32 = store32, .or32 = or32, .inject = inject};
    PoufMSVMX64Ops ops = {.abi_version = POUF_MSVM_X64_ABI_VERSION, .struct_size = sizeof ops,
        .now_ns = firmware_now, .generation_notify = firmware_unavailable,
        .watchdog_expired = firmware_unavailable, .boot_finalize = firmware_finalize,
        .diagnostics = firmware_diagnostics, .event_log = firmware_address};
    uint8_t generation[16] = {1};
    firmware_device = PoufMSVMX64Create(&memory, NULL, &ops, NULL, generation, error, capacity);
    return firmware_device ? 0 : -1;
}
// Firmware services are available only to privileged code that executes from
// identity-mapped RAM, as firmware does before and during boot services: real
// mode, or CPL 0 with the instruction's linear address equal to its physical
// address. Other IN/OUT executions, including user-mode code at the same
// virtual addresses after the OS boots, are left to the processor (#GP unless
// the OS granted I/O permission; the ports are otherwise unassigned). They
// cannot reach the firmware device or its fail-stop error path.
static int firmware_io_privileged(uint64_t insn_pc) {
    uint64_t cs, cr0, physical;
    if (read_register(reg_cs, &cs) || read_register(reg_cr0, &cr0)) return 0;
    if (!(cr0 & 1)) return 1;
    return (cs & 3) == 0 && qemu_plugin_translate_vaddr(insn_pc, &physical) && physical == insn_pc;
}
static void firmware_io(unsigned int vp, void *continuation, int write) {
    uint64_t rax, rdx;
    if (vp != 0 || read_register(reg_rax, &rax) || read_register(reg_rdx, &rdx)) return;
    uint32_t port = (uint16_t)rdx;
    if (port != 0x28 && port != 0x2c) return;
    // The continuation follows a one- or two-byte IN/OUT; its last byte
    // shares the instruction's page in every registered range.
    if (!firmware_io_privileged((uint64_t)(uintptr_t)continuation - 1)) return;
    char error[256] = {0};
    uint32_t value = (uint32_t)rax;
    if (ensure_firmware(error, sizeof error) || PoufMSVMX64Port(firmware_device, port, write, &value, error, sizeof error) ||
        (!write && write_register(reg_rax, value))) {
        failure(error[0] ? error : "firmware I/O register");
        if (firmware_sec_mode) _exit(91); // stop before executing the failed OUT/IN
        return;
    }
    if (firmware_sec_mode && write && port == 0x28) firmware_selector = value;
    if (firmware_sec_mode && write && port == 0x2c && firmware_selector == 0x2b) firmware_diag_gpa = value;
    qemu_plugin_outs(write ? "pouf firmware OUT completed\n" : "pouf firmware IN completed\n");
    qemu_plugin_set_pc((uint64_t)(uintptr_t)continuation);
}
static void on_firmware_in(unsigned int vp, void *continuation) { firmware_io(vp, continuation, 0); }
static void on_firmware_out(unsigned int vp, void *continuation) { firmware_io(vp, continuation, 1); }

// MSVM's BSD-2-Clause-Patent PowerManagementInterface.h defines the PM1a
// control register at 0x404, with SLP_EN at bit 13 and SLP_TYP at bits 12:10.
// The matching firmware DSDT specifies S5 as sleep type zero. This fixture
// implements only the control register; it does not implement S4 or reset.
// https://github.com/microsoft/mu_msvm/blob/main/MsvmPkg/Include/PowerManagementInterface.h
// https://github.com/microsoft/mu_msvm/blob/main/MsvmPkg/AcpiTables/Dsdt.asl
static int pm_control_io(uint16_t port, unsigned width, int write, uint32_t *value, int *poweroff) {
    if (!value || !poweroff || !((port == 0x404 && (width == 1 || width == 2)) ||
                                (port == 0x405 && width == 1))) return 0;
    unsigned shift = port == 0x405 ? 8 : 0;
    uint32_t mask = width == 2 ? 0xffff : 0xff;
    *poweroff = 0;
    if (write) {
        hyperv_pm_control = (uint16_t)((hyperv_pm_control & ~(mask << shift)) | ((*value & mask) << shift));
        if ((hyperv_pm_control & 0x2000) && !(hyperv_pm_control & 0x1c00)) *poweroff = 1;
    } else {
        *value = (hyperv_pm_control >> shift) & mask;
    }
    return 1;
}

// MSVM advertises two-byte GPE status and enable registers at 0x40c and
// 0x40e. Status is write-one-to-clear; this fixture generates no GPE events.
static int gpe0_io(uint16_t port, unsigned width, int write, uint32_t *value) {
    if (!value || (width != 1 && width != 2) || port < 0x40c ||
        port + width > 0x410 || (width == 2 && (port & 1))) return 0;
    int enable = port >= 0x40e;
    _Atomic uint16_t *reg = enable ? &hyperv_gpe_enable : &hyperv_gpe_status;
    unsigned shift = (port & 1) * 8;
    uint16_t mask = (uint16_t)((width == 2 ? 0xffffu : 0xffu) << shift);
    if (write) {
        uint16_t bits = (uint16_t)((*value << shift) & mask);
        if (enable) {
            uint16_t old = atomic_load(reg), next;
            do { next = (uint16_t)((old & ~mask) | bits); }
            while (!atomic_compare_exchange_weak(reg, &old, next));
        } else atomic_fetch_and(reg, (uint16_t)~bits);
    } else *value = (atomic_load(reg) & mask) >> shift;
    return 1;
}

static void pm_io(unsigned int vp, void *continuation, unsigned width, unsigned insn_len, int write) {
    void *ax = vp == 0 ? reg_rax : secondary.rax;
    void *dx = vp == 0 ? reg_rdx : secondary.rdx;
    void *sel = vp == 0 ? reg_cs : secondary.cs;
    void *control = vp == 0 ? reg_cr0 : secondary.cr0;
    uint64_t rax, rdx, cs, cr0, next;
    if (vp >= (smp_probe ? 2u : 1u) || read_register(ax, &rax) || read_register(dx, &rdx) ||
        read_register(sel, &cs) || read_register(control, &cr0) || ((cr0 & 1) && (cs & 3))) return;
    uint32_t value = (uint32_t)rax;
    int poweroff = 0;
    if (vp == 0 && (uint16_t)rdx >= 0x400 && (uint16_t)rdx < 0x440 && hyperv_pm_access_logs++ < 16) {
        char log[100];
        snprintf(log, sizeof log, "pouf Hyper-V PM access %s port=%04x width=%u value=%04x\n", write ? "write" : "read", (unsigned)(uint16_t)rdx, width, value & 0xffff);
        qemu_plugin_outs(log);
    }
    if (!((firmware_guest && (uint16_t)rdx >= 0x40c && (uint16_t)rdx < 0x410) ||
          (vp == 0 && shutdown_request_mode && ((uint16_t)rdx == 0x404 || (uint16_t)rdx == 0x405)))) return;
    if (guest_next_pc(vp, continuation, insn_len, &next)) { failure("PM I/O current PC read"); return; }
    if (!(firmware_guest && gpe0_io((uint16_t)rdx, width, write, &value)) &&
        !(vp == 0 && shutdown_request_mode && pm_control_io((uint16_t)rdx, width, write, &value, &poweroff))) return;
    if (!write) {
        uint64_t mask = width == 2 ? UINT64_C(0xffff) : UINT64_C(0xff);
        if (write_register(ax, (rax & ~mask) | value)) { failure("PM register read"); return; }
    }
    if (poweroff) qemu_plugin_outs("pouf Hyper-V PM S5 requested\n");
    if (vp == 1) next = secondary_resume(continuation, cr0, cs, next);
    qemu_plugin_set_pc(next);
}
static int secondary_real_mode(unsigned int vp, void *continuation) {
    uint64_t cr0, cs, rip;
    InstructionSite storage;
    const InstructionSite *site = site_view(continuation, &storage);
    return vp == 1 && guest_mode && site &&
           !read_register(secondary.cr0, &cr0) && !(cr0 & 1) &&
           !read_register(secondary.cs, &cs) && !read_register(secondary.rip, &rip) &&
           rip <= UINT64_C(0xffff) && site->tb_pc == ((cs & UINT64_C(0xffff)) << 4) + rip;
}
static void on_pm_in8(unsigned int vp, void *next) { pm_io(vp, next, 1, 1, 0); }
static void on_pm_in16(unsigned int vp, void *next) {
    if (!secondary_real_mode(vp, next)) pm_io(vp, next, 2, 2, 0);
}
static void on_pm_out8(unsigned int vp, void *next) { pm_io(vp, next, 1, 1, 1); }
static void on_pm_out16(unsigned int vp, void *next) {
    if (!secondary_real_mode(vp, next)) pm_io(vp, next, 2, 2, 1);
}
static void on_pm_real_out16(unsigned int vp, void *next) {
    if (secondary_real_mode(vp, next)) pm_io(vp, next, 2, 1, 1);
}

// MSVM advertises a 32-bit PM timer at 0x408. The ACPI PM timer runs at
// 3,579,545 Hz and wraps at the width declared by the FADT. This diagnostic
// implements the read-only counter, not PM1 timer status or SCI events.
// https://uefi.org/specs/ACPI/6.5/04_ACPI_Hardware_Specification.html
static uint32_t pm_timer_value(uint64_t seconds, uint32_t nanoseconds) {
    return (uint32_t)((uint64_t)(uint32_t)seconds * UINT64_C(3579545) +
                      (uint64_t)nanoseconds * UINT64_C(3579545) / UINT64_C(1000000000));
}
static void on_pm_timer_read(unsigned int vp, void *continuation) {
    void *rax = vp == 0 ? reg_rax : secondary.rax;
    void *rdx = vp == 0 ? reg_rdx : secondary.rdx;
    void *cs = vp == 0 ? reg_cs : secondary.cs;
    void *cr0 = vp == 0 ? reg_cr0 : secondary.cr0;
    uint64_t port, selector, control, next;
    if (secondary_real_mode(vp, continuation)) {
        // Without an operand-size prefix ED is IN AX,DX in real mode.
        // GPE words use a one-byte instruction; other ports pass through.
        pm_io(vp, continuation, 2, 1, 0);
        return;
    }
    if (vp >= (smp_probe ? 2u : 1u) || read_register(rdx, &port) || (uint16_t)port != 0x408 ||
        read_register(cs, &selector) || read_register(cr0, &control) || ((control & 1) && (selector & 3))) return;
    if (guest_next_pc(vp, continuation, 1, &next)) { failure("PM timer current PC read"); return; }
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000) {
        failure("PM timer clock");
        return;
    }
    if (write_register(rax, pm_timer_value((uint64_t)now.tv_sec, (uint32_t)now.tv_nsec))) {
        failure("PM timer register write");
        return;
    }
    qemu_plugin_set_pc(next);
}

static void on_sec_entry(unsigned int vp, void *unused) {
    (void)unused;
    uint64_t rbp;
    if (vp != 0) return;
    // The guest can later execute unrelated code at the same virtual address.
    // Each QEMU process performs this firmware handoff only once.
    if (atomic_exchange(&firmware_sec_entered, 1)) return;
    if (read_register(reg_rbp, &rbp) || rbp != firmware_sec_fv) {
        failure("SEC boot volume register mismatch");
        _exit(92);
    }
    qemu_plugin_outs("pouf MSVM SEC entry executed with boot volume\n");
}

static void on_sec_block(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 0 && !firmware_guest && firmware_diag_gpa && ++firmware_sec_blocks == ((firmware_netbsd_live || firmware_linux) ? UINT64_C(17179869184) : firmware_netbsd ? UINT64_C(4294967296) : firmware_boot ? 134217728 : 8388608)) {
        qemu_plugin_outs("pouf firmware bounded progress snapshot\n");
        dump_firmware_diagnostics(firmware_diag_gpa);
        _exit(90);
    }
}

static void on_translation(struct plugin_tb *tb, void *unused) {
    (void)unused;
    if (firmware_sec_mode) qemu_plugin_register_vcpu_tb_exec_cb(tb, on_sec_block, 0, NULL);
    if (guest_mode) qemu_plugin_register_vcpu_tb_exec_cb(tb, on_guest_block, x2apic_mode ? 1 : 0, (void *)(uintptr_t)qemu_plugin_tb_vaddr(tb));
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        unsigned char op[4] = {0};
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        size_t n = qemu_plugin_insn_data(insn, op, sizeof op);
        if (firmware_sec_mode && pc == firmware_sec_entry)
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_sec_entry, 1, NULL);
        if (firmware_sec_mode && ((pc >= 0x100000 && pc < firmware_ram_end()) || (firmware_high_ram_end() && pc >= UINT64_C(0x100000000) && pc < firmware_high_ram_end())) && n == 1 && (op[0] == 0xed || op[0] == 0xef))
            qemu_plugin_register_vcpu_insn_exec_cb(insn, op[0] == 0xed ? on_firmware_in : on_firmware_out, 3, (void *)(uintptr_t)(pc + 1));
        else if (firmware_io64_mode && pc >= 0x7e00 && pc < 0x8000 && n == 1 && (op[0] == 0xed || op[0] == 0xef))
            qemu_plugin_register_vcpu_insn_exec_cb(insn, op[0] == 0xed ? on_firmware_in : on_firmware_out, 3, (void *)(uintptr_t)(pc + 1));
        else if (firmware_io_mode && pc >= 0x7c00 && pc < 0x7e00 && n == 2 && op[0] == 0x66 && (op[1] == 0xed || op[1] == 0xef))
            qemu_plugin_register_vcpu_insn_exec_cb(insn, op[1] == 0xed ? on_firmware_in : on_firmware_out, 3, (void *)(uintptr_t)(pc + 2));
        else if (firmware_guest && guest_mode && n == 1 && op[0] == 0xed) {
            void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), 0);
            if (!site) { failure("PM timer site allocation or limit"); continue; }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_pm_timer_read, 3, site);
        }
        else if (firmware_guest && guest_mode && n == 1 && op[0] == 0xef) {
            void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), 0);
            if (!site) { failure("PM real-mode word I/O site allocation or limit"); continue; }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_pm_real_out16, 3, site);
        }
        else if ((firmware_guest || shutdown_request_mode) && guest_mode && n == 1 && (op[0] == 0xec || op[0] == 0xee)) {
            void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), 0);
            if (!site) { failure("PM byte I/O site allocation or limit"); continue; }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, op[0] == 0xec ? on_pm_in8 : on_pm_out8, 3, site);
        }
        else if ((firmware_guest || shutdown_request_mode) && guest_mode && n == 2 && op[0] == 0x66 && (op[1] == 0xed || op[1] == 0xef)) {
            void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), 0);
            if (!site) { failure("PM word I/O site allocation or limit"); continue; }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, op[1] == 0xed ? on_pm_in16 : on_pm_out16, 3, site);
        }
        else if (guest_mode && x2apic_mode && n == 4 && op[0] == 0x0f && op[1] == 0x1f && op[2] == 0x46 && op[3] == 0x5b)
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_x2_ack, 0, (void *)(uintptr_t)pc);
        else if ((guest_mode || (pc >= 0x7c00 && pc < (page_mode ? 0x8400 : 0x7e00))) &&
            n == 2 && op[0] == 0x0f && op[1] == 0x30) {
            void *context = (void *)(uintptr_t)(pc + 2);
            if (guest_mode) {
                void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), 0);
                if (!site) { failure("WRMSR site allocation or limit"); continue; }
                context = site;
            }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_wrmsr, 3, context);
        }
        else if (page_mode && (guest_mode || (pc >= 0x7c00 && pc < 0x8400)) && n == 2 && op[0] == 0x0f && op[1] == 0xa2) {
            void *context = (void *)(uintptr_t)(pc + 2);
            if (guest_mode) {
                void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), 0);
                if (!site) { failure("CPUID site allocation or limit"); continue; }
                context = site;
            }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_cpuid, 3, context);
        }
        else if (page_mode && (guest_mode || (pc >= 0x7c00 && pc < 0x8400)) && n == 2 && op[0] == 0x0f && op[1] == 0x32) {
            void *context = (void *)(uintptr_t)(pc + 2);
            if (guest_mode) {
                void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), 0);
                if (!site) { failure("RDMSR site allocation or limit"); continue; }
                context = site;
            }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_rdmsr, 3, context);
        }
        else if (page_mode && (guest_mode || (pc >= 0x9000 && pc < 0xc000)) && (pc & 4095) == 2 &&
                 op[0] == 0x40 && (n == 1 || (n == 2 && op[1] == 0x90))) {
            void *context = (void *)(uintptr_t)(pc | (n == 2));
            if (guest_mode) {
                void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), n == 2);
                if (!site) { failure("hypercall marker site allocation or limit"); continue; }
                context = site;
            }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_mode_marker, 3, context);
        }
        else if ((page_mode || (pc >= 0x7c00 && pc < 0x7e00)) &&
                 n == 3 && op[0] == 0x0f && op[1] == 0x01 && op[2] == 0xc1) {
            void *context = (void *)(uintptr_t)(pc + 3);
            if (guest_mode) {
                void *site = instruction_site_context(pc, qemu_plugin_tb_vaddr(tb), 0);
                if (!site) { failure("hypercall site allocation or limit"); continue; }
                context = site;
            }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_hypercall, 3, context);
        }
    }
}

__attribute__((visibility("default"))) int qemu_plugin_install(plugin_id id, const void *info, int argc, char **argv) {
    (void)info;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "smp-probe=on") == 0) smp_probe = 1;
        else if (strcmp(argv[i], "shared-ram-probe=on") == 0) shared_ram_probe = 1;
        else if (strcmp(argv[i], "shared-ram-io=on") == 0) shared_ram_io = 1;
        else if (strcmp(argv[i], "external-msi=on") == 0) external_msi_mode = 1;
        else if (strcmp(argv[i], "worker-pump=on") == 0) worker_pump_mode = 1;
        else if (strcmp(argv[i], "worker-memory=on") == 0) worker_memory_mode = 1;
        else if (strcmp(argv[i], "no-eoi=on") == 0) suppress_eoi = 1;
        else if (strcmp(argv[i], "page=on") == 0) page_mode = 1;
        else if (strcmp(argv[i], "force32=on") == 0) force_32_mode = 1;
        else if (strcmp(argv[i], "static-pc=on") == 0) static_instruction_pc = 1;
        else if (strcmp(argv[i], "guest=on") == 0) guest_mode = 1;
        else if (strcmp(argv[i], "net=on") == 0) network_mode = 1;
        else if (strcmp(argv[i], "disk=on") == 0) disk_mode = 1;
        else if (strcmp(argv[i], "optical=on") == 0) optical_mode = 1;
        else if (strcmp(argv[i], "kvp=on") == 0) kvp_mode = 1;
        else if (strcmp(argv[i], "timesync=on") == 0) timesync_mode = 1;
        else if (strcmp(argv[i], "shutdown=on") == 0) shutdown_mode = 1;
        else if (strcmp(argv[i], "shutdown-request=on") == 0) shutdown_request_mode = 1;
        else if (strcmp(argv[i], "heartbeat-delay=on") == 0) heartbeat_delay_probe = 1;
        else if (strcmp(argv[i], "kvp-probe=on") == 0) kvp_probe_mode = 1;
        else if (strcmp(argv[i], "idle-pump=on") == 0) idle_pump_mode = 1;
        else if (strcmp(argv[i], "resource=on") == 0) resource_mode = 1;
        else if (strcmp(argv[i], "idle-arp-probe=on") == 0) idle_arp_probe = 1;
        else if (strcmp(argv[i], "x2apic=on") == 0) x2apic_mode = 1;
        else if (strcmp(argv[i], "firmware-io=on") == 0) firmware_io_mode = 1;
        else if (strcmp(argv[i], "firmware-io64=on") == 0) firmware_io64_mode = 1;
        else if (strcmp(argv[i], "firmware-hyperv=on") == 0) firmware_hyperv_mode = 1;
        else if (strcmp(argv[i], "firmware-timer-probe=on") == 0) firmware_timer_probe = 1;
        else if (strcmp(argv[i], "firmware-timer-expire=on") == 0) firmware_timer_expire = 1;
        else if (strcmp(argv[i], "firmware-no-synic=on") == 0) firmware_no_synic = 1;
        else if (strcmp(argv[i], "firmware-timer-deliver=on") == 0) firmware_timer_deliver = 1;
        else if (strcmp(argv[i], "firmware-continue=on") == 0) firmware_continue = 1;
        else if (strcmp(argv[i], "firmware-boot=on") == 0) firmware_boot = 1;
        else if (strcmp(argv[i], "firmware-ram256=on") == 0) firmware_ram256 = 1;
        else if (strcmp(argv[i], "firmware-ram1024=on") == 0) firmware_ram1024 = 1;
        else if (strcmp(argv[i], "firmware-ram2048=on") == 0) firmware_ram2048 = 1;
        else if (strcmp(argv[i], "firmware-ram3072=on") == 0) firmware_ram3072 = 1;
        else if (strcmp(argv[i], "firmware-ram4096=on") == 0) firmware_ram4096 = 1;
        else if (strcmp(argv[i], "firmware-ram6144=on") == 0) firmware_ram6144 = 1;
        else if (strcmp(argv[i], "firmware-ram8192=on") == 0) firmware_ram8192 = 1;
        else if (strcmp(argv[i], "firmware-q35-split=on") == 0) firmware_q35_split_ram = 1;
        else if (strcmp(argv[i], "firmware-efi-exit=on") == 0) firmware_efi_exit = 1;
        else if (strcmp(argv[i], "firmware-netbsd=on") == 0) firmware_netbsd = 1;
        else if (strcmp(argv[i], "firmware-netbsd-install=on") == 0) firmware_netbsd_install = 1;
        else if (strcmp(argv[i], "firmware-netbsd-live=on") == 0) firmware_netbsd_live = 1;
        else if (strcmp(argv[i], "firmware-linux=on") == 0) firmware_linux = 1;
        else if (strcmp(argv[i], "firmware-guest=on") == 0) firmware_guest = 1;
        else if (strncmp(argv[i], "sec-entry=", 10) == 0) {
            char *end = NULL;
            firmware_sec_entry = strtoull(argv[i] + 10, &end, 0);
            if (!end || *end || firmware_sec_entry < 0x100000 || firmware_sec_entry >= 0x900000) return -1;
            firmware_sec_mode = 1;
        }
        else if (strncmp(argv[i], "sec-fv=", 7) == 0) {
            char *end = NULL;
            firmware_sec_fv = strtoull(argv[i] + 7, &end, 0);
            if (!end || *end || firmware_sec_fv < 0x100000 || firmware_sec_fv >= 0x900000) return -1;
        }
        else return -1;
    }
    if (smp_probe && (!firmware_guest || !page_mode || !guest_mode || x2apic_mode || force_32_mode)) return -1;
    if (shared_ram_probe && ((!smp_probe && !worker_pump_mode) || !firmware_ram2048 || !firmware_guest)) return -1;
    if (shared_ram_io && !shared_ram_probe) return -1;
    if (external_msi_mode && ((!smp_probe && !worker_pump_mode) || !shared_ram_io || x2apic_mode)) return -1;
    if (worker_pump_mode && !external_msi_mode) return -1;
    if (worker_memory_mode && (!worker_pump_mode || !shared_ram_io)) return -1;
    if (firmware_sec_mode && !firmware_sec_fv) return -1;
    if ((firmware_io_mode || firmware_io64_mode) && (page_mode || guest_mode)) return -1;
    if (firmware_sec_mode && (page_mode || guest_mode) && !firmware_hyperv_mode) return -1;
    if (firmware_hyperv_mode && (!firmware_sec_mode || !page_mode || !guest_mode)) return -1;
    if (firmware_timer_probe && !firmware_hyperv_mode) return -1;
    if (timesync_mode && (!firmware_timer_probe || !guest_mode)) return -1;
    if (shutdown_mode && (!firmware_timer_probe || !guest_mode)) return -1;
    if (shutdown_request_mode && !shutdown_mode) return -1;
    if (heartbeat_delay_probe && (!firmware_timer_probe || !guest_mode)) return -1;
    if (firmware_timer_expire && (!firmware_timer_probe || !idle_pump_mode)) return -1;
    if (firmware_no_synic && (!firmware_timer_expire || firmware_timer_deliver)) return -1;
    if (firmware_timer_deliver && !firmware_timer_expire) return -1;
    if (firmware_continue && !firmware_timer_deliver) return -1;
    if (firmware_boot && !firmware_continue) return -1;
    if ((firmware_ram256 || firmware_ram1024 || firmware_ram2048 || firmware_ram3072 || firmware_ram4096 || firmware_ram6144 || firmware_ram8192) && !firmware_boot) return -1;
    if (firmware_ram256 + firmware_ram1024 + firmware_ram2048 + firmware_ram3072 + firmware_ram4096 + firmware_ram6144 + firmware_ram8192 > 1) return -1;
    if (firmware_q35_split_ram && (!firmware_boot || (!firmware_ram3072 && !firmware_ram4096 && !firmware_ram6144 && !firmware_ram8192))) return -1;
    if ((firmware_ram6144 || firmware_ram8192) && !firmware_q35_split_ram) return -1;
    if (firmware_efi_exit && !firmware_boot) return -1;
    if (firmware_netbsd && !firmware_boot) return -1;
    if (firmware_netbsd_install && !firmware_netbsd) return -1;
    if (firmware_netbsd_live && !firmware_netbsd_install) return -1;
    if (firmware_linux && (!firmware_boot || firmware_netbsd)) return -1;
    if (firmware_guest && (!firmware_boot || firmware_linux || firmware_netbsd || firmware_efi_exit)) return -1;
    if (kvp_probe_mode && (!kvp_mode || !firmware_guest)) return -1;
    if (idle_arp_probe && (!idle_pump_mode || !network_mode)) return -1;
    if (resource_mode && !firmware_guest) return -1;
    if (firmware_io_mode + firmware_io64_mode + firmware_sec_mode > 1) return -1;
    if ((force_32_mode || guest_mode) && !page_mode) return -1;
    if ((network_mode || disk_mode || resource_mode || optical_mode || kvp_mode || static_instruction_pc || idle_pump_mode || x2apic_mode) && !guest_mode) return -1;
    if (shared_ram_probe) {
#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
        return -1;
#else
        const char *path = getenv("POUF_MSVM_X64_SHARED_RAM_FILE");
        if (!path || !*path) return -1;
        int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        struct stat st;
        if (fd < 0) return -1;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size != INT64_C(2147483648)) {
            close(fd); return -1;
        }
        shared_ram_size = (size_t)st.st_size;
        void *map = mmap(NULL, shared_ram_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        close(fd);
        if (map == MAP_FAILED) return -1;
        if (!__atomic_always_lock_free(4, 0)) { munmap(map, shared_ram_size); return -1; }
        shared_ram = map;
        qemu_plugin_outs("pouf experimental shared RAM atomics enabled\n");
        if (shared_ram_io) qemu_plugin_outs("pouf experimental shared RAM bulk I/O enabled\n");
#endif
    }
    if (external_msi_mode) {
        const char *path = getenv("POUF_MSVM_X64_MSI_SOCKET");
        struct sockaddr_un addr = {.sun_family = AF_UNIX};
        if (!path || !*path || strlen(path) >= sizeof addr.sun_path) return -1;
        memcpy(addr.sun_path, path, strlen(path) + 1);
        external_msi_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (external_msi_fd < 0 || connect(external_msi_fd, (struct sockaddr *)&addr, sizeof addr)) {
            if (external_msi_fd >= 0) close(external_msi_fd);
            external_msi_fd = -1;
            return -1;
        }
        qemu_plugin_outs("pouf experimental external MSI bridge connected\n");
    }
    if (worker_memory_mode) {
        const char *path = getenv("POUF_MSVM_X64_MEMORY_SOCKET");
        struct sockaddr_un addr = {.sun_family = AF_UNIX};
        if (!path || !*path || strlen(path) >= sizeof addr.sun_path) return -1;
        memcpy(addr.sun_path, path, strlen(path) + 1);
        worker_memory_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (worker_memory_fd < 0 || connect(worker_memory_fd, (struct sockaddr *)&addr, sizeof addr)) return -1;
        struct timeval timeout = {.tv_sec = 7};
        if (setsockopt(worker_memory_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) ||
            setsockopt(worker_memory_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout)) return -1;
        qemu_plugin_outs("pouf experimental worker mediated RAM connected\n");
    }
    if (smp_probe && idle_pump_mode && init_ap_wake()) return -1;
    if (worker_pump_mode) qemu_plugin_register_atexit_cb(id, worker_pump_exit, NULL);
    if (firmware_guest) qemu_plugin_outs("pouf generic firmware guest mode enabled\n");
    if (guest_mode) qemu_plugin_register_flush_cb(id, on_flush, NULL);
    qemu_plugin_register_vcpu_init_cb(id, on_vcpu_init, NULL);
    if (idle_pump_mode) qemu_plugin_register_vcpu_idle_cb(id, on_guest_idle, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, on_translation, NULL);
    qemu_plugin_register_vcpu_discon_cb(id, 1, on_interrupt, NULL);
    return 0;
}
