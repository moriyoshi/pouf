// Controlled ICR experiments for the 32-bit BIOS and 64-bit UEFI fixtures.
// This is not a complete LAPIC frontend or a general guest-code interceptor.
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include "libpouf_ena.h"

typedef uint64_t plugin_id;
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
extern bool qemu_plugin_read_register(void *, GByteArray *);
extern bool qemu_plugin_write_register(void *, GByteArray *);
extern bool qemu_plugin_translate_vaddr(uint64_t, uint64_t *);
extern int qemu_plugin_read_memory_hwaddr(uint64_t, GByteArray *, size_t);
extern int qemu_plugin_write_memory_hwaddr(uint64_t, GByteArray *);
extern void qemu_plugin_register_vcpu_init_cb(plugin_id, void (*)(unsigned int, void *), void *);
extern void qemu_plugin_register_vcpu_tb_trans_cb(plugin_id, void (*)(struct plugin_tb *, void *), void *);
extern void qemu_plugin_register_flush_cb(plugin_id, void (*)(plugin_id, void *), void *);
extern void qemu_plugin_register_atexit_cb(plugin_id, void (*)(plugin_id, void *), void *);
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct plugin_insn *, void (*)(unsigned int, void *), int, void *);
extern void qemu_plugin_set_pc(uint64_t);
extern void qemu_plugin_outs(const char *);

__attribute__((visibility("default"))) int qemu_plugin_version = 7;
static void *registers[2][16];
static const char *register_names[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                      "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
static int uefi_mode;
static int handoff_mode;
static int chain_mode;
static atomic_int uefi_active;
struct store_site { struct store_site *next; uint64_t pc; size_t len; uint8_t code[15]; };
static pthread_mutex_t sites_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned int sites_count;
static int site_limit_reported;
static struct store_site *sites;
static uint32_t latched_icr;
static int icr_latched;
static atomic_uint bsp_svr = 0x1ff;

/* QEMU invokes flush only when all vCPUs are stopped. Plugin state such as
 * active handoff and ICR readback is deliberately not a reset detector. */
static void flush_sites(plugin_id id, void *unused) {
    (void)id; (void)unused;
    pthread_mutex_lock(&sites_lock);
    while (sites) {
        struct store_site *next = sites->next;
        free(sites);
        sites = next;
    }
    sites_count = 0;
    site_limit_reported = 0;
    pthread_mutex_unlock(&sites_lock);
}

static struct store_site *new_site(const struct store_site *candidate) {
    pthread_mutex_lock(&sites_lock);
    struct store_site *site = sites_count < 65536 ? malloc(sizeof *site) : NULL;
    if (site) {
        *site = *candidate;
        site->next = sites;
        sites = site;
        sites_count++;
    } else if (!site_limit_reported) {
        site_limit_reported = 1;
        qemu_plugin_outs("pouf Nitro interceptor site limit or allocation failure\n");
    }
    pthread_mutex_unlock(&sites_lock);
    return site;
}

static void init(unsigned int vp, void *unused) {
    (void)unused;
    if (vp >= 2 || (uefi_mode && vp != 0)) return;
    GArray *array = qemu_plugin_get_registers();
    if (!array) return;
    unsigned int width = g_array_get_element_size(array);
    if (sizeof(uintptr_t) == 8 && width == 32 && array->len <= 1024) {
        for (unsigned int i = 0; i < array->len; i++) {
            void *handle = NULL;
            const char *name = NULL;
            const char *row = array->data + (size_t)i * width;
            memcpy(&handle, row, sizeof handle);
            memcpy(&name, row + sizeof handle, sizeof name);
            if (!name || !handle) continue;
            for (unsigned int r = 0; r < (uefi_mode ? 16U : 8U); r++)
                if (strcmp(name, register_names[r]) == 0) registers[vp][r] = handle;
        }
    }
    g_array_free(array, 1);
    for (unsigned int r = 0; r < (uefi_mode ? 16U : 8U); r++)
        if (!registers[vp][r]) qemu_plugin_outs("pouf Nitro ICR register discovery failed\n");
}

static int read_register(void *handle, uint64_t *value) {
    if (!handle) return -1;
    GByteArray *buffer = g_byte_array_new();
    if (!qemu_plugin_read_register(handle, buffer) || buffer->len == 0 || buffer->len > 8) {
        uint8_t *data = g_byte_array_free(buffer, 0);
        if (data) g_free(data);
        return -1;
    }
    *value = 0;
    for (unsigned int i = 0; i < buffer->len; i++) *value |= (uint64_t)buffer->data[i] << (8 * i);
    uint8_t *data = g_byte_array_free(buffer, 0);
    if (data) g_free(data);
    return 0;
}

static int read_apic(uint32_t offset, uint32_t *value) {
    GByteArray *buffer = g_byte_array_new();
    int result = qemu_plugin_read_memory_hwaddr(UINT64_C(0xfee00000) + offset, buffer, 4);
    unsigned int len = buffer->len;
    uint8_t *data = g_byte_array_free(buffer, 0);
    if (!result && data && len == 4)
        *value = (uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
    else result = -1;
    if (data) g_free(data);
    return result;
}

static int read_svr(uint32_t *value) { return read_apic(0xf0, value); }

static int write_apic(uint32_t offset, uint32_t value) {
    uint8_t bytes[4] = {value, value >> 8, value >> 16, value >> 24};
    GByteArray *buffer = g_byte_array_new();
    g_byte_array_append(buffer, bytes, sizeof bytes);
    int result = qemu_plugin_write_memory_hwaddr(UINT64_C(0xfee00000) + offset, buffer);
    g_byte_array_unref(buffer);
    return result;
}

static void store(unsigned int vp, void *opaque) {
    if (vp >= 2 || (uefi_mode && (vp != 0 || !atomic_load(&uefi_active)))) return;
    struct store_site *site = opaque;
    uint64_t regs[16] = {0}, address, physical;
    uint32_t svr, value;
    for (unsigned int r = 0; r < (uefi_mode ? 16U : 8U); r++)
        if (read_register(registers[vp][r], &regs[r])) return;
    if (PoufNitroLAPICStore(site->code, site->len, uefi_mode ? 64 : 32, regs, site->pc, &address, &value) ||
        !qemu_plugin_translate_vaddr(address, &physical)) return;
    // The BIOS fixture serializes this BSP SVR write with the AP's send
    // request through its test handshake. This is not a general APIC state
    // monitor and does not establish atomicity for arbitrary guest code.
    if (!uefi_mode && vp == 0 && physical == 0xfee000f0) {
        atomic_store(&bsp_svr, value);
        return;
    }
    // The fixture sets a physical destination of BSP APIC ID 0 immediately
    // before this exact fixed-vector store. Drop it while the BSP is disabled
    // so QEMU does not deliver the event later after the BSP is enabled.
    if (!uefi_mode && vp == 1 && physical == 0xfee00300 && value == 0x40 &&
        PoufNitroLAPICAcceptFixed(1, atomic_load(&bsp_svr)) == 0) {
        qemu_plugin_outs("pouf Nitro disabled-BSP fixed interrupt suppressed\n");
        qemu_plugin_set_pc(site->pc + site->len);
        return;
    }
    // The chain fixture executes flat 64-bit MOVs on a parked-AP test path.
    // Preserve the mask on writes to the disabled BSP's implemented LVTs.
    if (chain_mode && vp == 0 && physical >= 0xfee002f0 && physical <= 0xfee00370 &&
        physical != 0xfee00300 && !read_svr(&svr)) {
        PoufLAPICDecision decision;
        uint32_t offset = (uint32_t)(physical - 0xfee00000);
        if (!PoufNitroLAPICWrite(1, offset, value, svr, &decision) &&
            decision.action == POUF_LAPIC_FORWARD && decision.value != value &&
            !write_apic(offset, decision.value)) {
            qemu_plugin_outs("pouf Nitro disabled-BSP LVT mask retained\n");
            qemu_plugin_set_pc(site->pc + site->len);
        }
        return;
    }
    if (vp != 0 || physical != 0xfee00300 || read_svr(&svr)) return;
    PoufLAPICDecision decision;
    if (PoufNitroLAPICWrite(1, 0x300, value, svr, &decision) != 0) return;
    if (decision.action == POUF_LAPIC_SUPPRESS_ICR) {
        // The controlled instruction is a plain 32-bit MOV. Preserve the
        // policy's idle readback for the matching read in this test guest.
        latched_icr = decision.value;
        icr_latched = 1;
        qemu_plugin_outs("pouf Nitro disabled-BSP INIT/SIPI suppressed\n");
        qemu_plugin_set_pc(site->pc + site->len);
    } else {
        // A later real ICR write supersedes the synthetic readback. This
        // covers only writes observed by this bounded fixture interceptor.
        icr_latched = 0;
    }
}

// Both fixtures assume flat segments. Decode only plain 32-bit MOV loads,
// then verify the translated address before replacing a controlled test read.
static void read_test_icr(unsigned int vp, void *opaque) {
    if (vp != 0 || !icr_latched || (uefi_mode && !atomic_load(&uefi_active))) return;
    struct store_site *site = opaque;
    uint64_t regs[16] = {0}, address, physical;
    uint32_t svr, destination;
    for (unsigned int r = 0; r < (uefi_mode ? 16U : 8U); r++)
        if (read_register(registers[vp][r], &regs[r])) return;
    if (PoufNitroLAPICLoad(site->code, site->len, uefi_mode ? 64 : 32, regs, site->pc, &address, &destination) ||
        destination >= (uefi_mode ? 16U : 8U) || !qemu_plugin_translate_vaddr(address, &physical) ||
        physical != 0xfee00300 || read_svr(&svr) || (svr & 0x100)) return;
    uint8_t bytes[8] = {latched_icr, latched_icr >> 8, latched_icr >> 16, latched_icr >> 24};
    GByteArray *buffer = g_byte_array_new();
    g_byte_array_append(buffer, bytes, sizeof bytes);
    bool ok = qemu_plugin_write_register(registers[vp][destination], buffer);
    g_byte_array_unref(buffer);
    if (!ok) return;
    qemu_plugin_outs("pouf Nitro disabled-BSP ICR readback supplied\n");
    qemu_plugin_set_pc(site->pc + site->len);
}

// Distinct markers select either the direct fixture or the chainloader path.
// Neither marker establishes the mode or segment state of arbitrary code.
static void activate_uefi(unsigned int vp, void *unused) {
    if (vp != 0) return;
    if (chain_mode) {
        struct store_site *marker = unused;
        icr_latched = 0;
        atomic_store(&uefi_active, 1);
        qemu_plugin_outs("pouf Nitro chain handoff interceptor activated\n");
        /* Force a new block after the marker; see the experiment's limits. */
        qemu_plugin_set_pc(marker->pc + marker->len);
        return;
    }
    if (handoff_mode) {
        PoufLAPICDecision decision;
        uint32_t version, value;
        if (PoufNitroLAPICHandoff(&decision) || !(decision.flags & POUF_LAPIC_MASK_LVT) ||
            read_apic(0x30, &version)) {
            qemu_plugin_outs("pouf Nitro fixture handoff failed\n");
            return;
        }
        // The AP is stopped at this fixture marker. The backend still needs
        // real vCPU and interrupt-routing synchronization for arbitrary guests.
        static const struct { uint32_t offset, min_lvt; } lvt[] = {
            {0x320, 0}, {0x350, 1}, {0x360, 2}, {0x370, 3},
            {0x340, 4}, {0x330, 5}, {0x2f0, 6},
        };
        uint32_t maximum = (version >> 16) & 0xff;
        for (unsigned i = 0; i < sizeof lvt / sizeof lvt[0]; i++) {
            if (maximum >= lvt[i].min_lvt &&
                (read_apic(lvt[i].offset, &value) || write_apic(lvt[i].offset, value | 0x10000))) {
                qemu_plugin_outs("pouf Nitro fixture LVT handoff failed\n");
                return;
            }
        }
        if (write_apic(0xf0, decision.value)) {
            qemu_plugin_outs("pouf Nitro fixture SVR handoff failed\n");
            return;
        }
        qemu_plugin_outs("pouf Nitro fixture handoff applied\n");
    }
    atomic_store(&uefi_active, 1);
}

static void translate(struct plugin_tb *tb, void *unused) {
    (void)unused;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (!uefi_mode && (pc < 0x7c00 || pc >= 0x8c00)) continue;
        struct store_site candidate = {.pc = pc};
        candidate.len = qemu_plugin_insn_data(insn, candidate.code, sizeof candidate.code);
        uint64_t regs[16] = {0}, address;
        uint32_t value, destination;
        if (candidate.len == 0 || candidate.len > sizeof candidate.code) continue;
        if (uefi_mode) {
            static const uint8_t marker[] = {0x0f, 0x1f, 0x84, 0x88, 0x31, 0x52, 0x73, 0x14};
            static const uint8_t chain_marker[] = {0x0f, 0x1f, 0x84, 0x88, 0x42, 0x63, 0x15, 0x37};
            static const uint8_t store_code[] = {0x41, 0x89, 0x86, 0x00, 0x03, 0x00, 0x00};
            static const uint8_t load_code[] = {0x41, 0x8b, 0x86, 0x00, 0x03, 0x00, 0x00};
            if (candidate.len == sizeof marker && !memcmp(candidate.code, chain_mode ? chain_marker : marker, sizeof marker)) {
                struct store_site *site = NULL;
                if (chain_mode) {
                    site = new_site(&candidate);
                    if (!site) continue;
                }
                qemu_plugin_register_vcpu_insn_exec_cb(insn, activate_uefi, chain_mode ? 3 : 0, site);
                continue;
            }
            if (chain_mode) {
                if (!atomic_load(&uefi_active)) continue;
            } else if (candidate.len != sizeof store_code ||
                       (memcmp(candidate.code, store_code, sizeof store_code) &&
                        memcmp(candidate.code, load_code, sizeof load_code))) continue;
        }
        if (!PoufNitroLAPICLoad(candidate.code, candidate.len, uefi_mode ? 64 : 32, regs, pc, &address, &destination)) {
            struct store_site *site = new_site(&candidate);
            if (site) qemu_plugin_register_vcpu_insn_exec_cb(insn, read_test_icr, 3, site);
            continue;
        }
        if (PoufNitroLAPICStore(candidate.code, candidate.len, uefi_mode ? 64 : 32, regs, pc, &address, &value)) continue;
        struct store_site *site = new_site(&candidate);
        if (site) qemu_plugin_register_vcpu_insn_exec_cb(insn, store, 3, site);
    }
}

__attribute__((visibility("default"))) int qemu_plugin_install(plugin_id id, const void *info, int argc, char **argv) {
    (void)info;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "uefi=on") == 0 && !uefi_mode) uefi_mode = 1;
        else if (strcmp(argv[i], "handoff=on") == 0 && !handoff_mode) handoff_mode = 1;
        else if (strcmp(argv[i], "chain=on") == 0 && !chain_mode) chain_mode = 1;
        else return -1;
    }
    if ((handoff_mode || chain_mode) && !uefi_mode) return -1;
    if (handoff_mode && chain_mode) return -1;
    qemu_plugin_register_vcpu_init_cb(id, init, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    qemu_plugin_register_flush_cb(id, flush_sites, NULL);
    qemu_plugin_register_atexit_cb(id, flush_sites, NULL);
    return 0;
}
