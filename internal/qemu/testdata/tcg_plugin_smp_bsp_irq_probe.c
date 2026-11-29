#define _POSIX_C_SOURCE 200809L
#include <time.h>
#include <errno.h>
#include <poll.h>
// Independent synthetic probe: inject MSIs to a halted BSP from an AP marker
// or from the BSP's own idle callback.
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t plugin_id;
typedef struct { uint8_t *data; unsigned int len; } GByteArray;
struct plugin_tb;
struct plugin_insn;
extern GByteArray *g_byte_array_new(void);
extern GByteArray *g_byte_array_append(GByteArray *, const uint8_t *, unsigned int);
extern void g_byte_array_unref(GByteArray *);
extern uint8_t *g_byte_array_free(GByteArray *, int);
extern void g_free(void *);
extern void qemu_plugin_register_vcpu_tb_trans_cb(plugin_id, void (*)(struct plugin_tb *, void *), void *);
extern void qemu_plugin_register_vcpu_idle_cb(plugin_id, void (*)(unsigned int, void *), void *);
extern void qemu_plugin_register_vcpu_resume_cb(plugin_id, void (*)(unsigned int, void *), void *);
extern void qemu_plugin_register_vcpu_discon_cb(plugin_id, int, void (*)(unsigned int, int, uint64_t, uint64_t, void *), void *);
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct plugin_insn *, void (*)(unsigned int, void *), int, void *);
extern int qemu_plugin_write_memory_hwaddr(uint64_t, GByteArray *);
extern int qemu_plugin_read_memory_hwaddr(uint64_t, GByteArray *, size_t);
extern void qemu_plugin_outs(const char *);

__attribute__((visibility("default"))) int qemu_plugin_version = 7;
static _Atomic unsigned int idle, idle_epoch, pending;
static unsigned int used_epoch, sent, limit = 2;
static int auto_eoi, hold_idle, short_hold, self_inject, halt_ap, inject_on_hlt, poll_before_inject, wait_timer_mask, ap_irq;
static _Atomic unsigned int self_ready, ap_idle, ap_iterations;
static _Atomic unsigned int ap_pending, ap_sent, bsp_entries;
static uint8_t interrupt_vector = 0x51;
static _Atomic unsigned int holding;

static int write32(uint64_t address, uint32_t value) {
    uint8_t data[] = {value, value >> 8, value >> 16, value >> 24};
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, data, sizeof data);
    int result = qemu_plugin_write_memory_hwaddr(address, array);
    g_byte_array_unref(array);
    return result;
}

static int guest_byte(uint64_t address) {
    GByteArray *array = g_byte_array_new();
    int result = qemu_plugin_read_memory_hwaddr(address, array, 1);
    unsigned int len = array->len;
    uint8_t *data = g_byte_array_free(array, 0);
    int value = result == 0 && len == 1 && data ? data[0] : -1;
    if (data) g_free(data);
    return value;
}

#ifdef POUF_IDLE_CGO_BRIDGE
extern int PoufIdleCGOInject(void);
int pouf_cgo_inject(void) { return write32(0xfee00000, interrupt_vector); }
#endif

static void on_idle(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 1 && halt_ap && atomic_load(&self_ready)) {
        if (!atomic_exchange(&ap_idle, 1)) qemu_plugin_outs("pouf AP entered idle\n");
        return;
    }
    if (vp == 0) {
        unsigned int ap_before = atomic_load(&ap_iterations);
        int injected = 0;
        atomic_fetch_add(&idle_epoch, 1);
        atomic_store(&holding, 1);
        atomic_store(&idle, 1);
        if (self_inject && !inject_on_hlt && atomic_load(&self_ready) && (!halt_ap || atomic_load(&ap_idle)) && sent < limit && (!wait_timer_mask || guest_byte(0x504) == 1) && (!ap_irq || sent + 1 < limit || guest_byte(0x505) == 200)) {
            unsigned int expected = 0;
            if (atomic_compare_exchange_strong(&pending, &expected, 1)) {
                if (poll_before_inject) {
                    int result;
                    do { result = poll(NULL, 0, 10); } while (result < 0 && errno == EINTR);
                    if (result != 0) {
                        atomic_store(&pending, 0);
                        atomic_store(&holding, 0);
                        qemu_plugin_outs("pouf BSP pre-injection poll failed\n");
                        return;
                    }
                    qemu_plugin_outs("pouf BSP pre-injection poll complete\n");
                }
#ifdef POUF_IDLE_CGO_BRIDGE
                int result = PoufIdleCGOInject();
#else
                int result = write32(0xfee00000, interrupt_vector);
#endif
                if (result) atomic_store(&pending, 0);
                else { sent++; injected = 1; }
                char log[80];
                snprintf(log, sizeof log, "pouf BSP self MSI result=%d\n", result);
                qemu_plugin_outs(log);
            }
        }
        if (hold_idle) {
            struct timespec delay = {0, short_hold ? 1000000 : 250000000};
            while (nanosleep(&delay, &delay) && errno == EINTR) {}
            qemu_plugin_outs("pouf BSP idle hold complete\n");
        }
        if (injected && atomic_load(&ap_iterations) != ap_before)
            qemu_plugin_outs("pouf AP progressed during BSP injection callback\n");
        atomic_store(&holding, 0);
    }
}
static void on_resume(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 0) {
        atomic_store(&idle, 0);
        if (atomic_load(&pending)) qemu_plugin_outs("pouf BSP resumed with MSI pending\n");
    }
}

static void inject(unsigned int vp, void *unused) {
    (void)unused;
    if (vp != 1) return;
    if (self_inject) {
        atomic_fetch_add(&ap_iterations, 1);
        if (!atomic_exchange(&self_ready, 1) && halt_ap && write32(0x502, 1))
            qemu_plugin_outs("pouf AP halt request failed\n");
        if (ap_irq && atomic_load(&ap_sent) < 200 &&
            atomic_load(&ap_sent) <= atomic_load(&bsp_entries) && guest_byte(0x504) == 1) {
            unsigned int expected = 0;
            if (atomic_compare_exchange_strong(&ap_pending, &expected, 1)) {
                int result = write32(0xfee01000, interrupt_vector);
                if (result) atomic_store(&ap_pending, 0);
                else {
                    atomic_fetch_add(&ap_sent, 1);
                    if (atomic_load(&holding)) qemu_plugin_outs("pouf AP MSI during BSP idle callback\n");
                }
                char log[80];
                snprintf(log, sizeof log, "pouf AP self MSI result=%d\n", result);
                qemu_plugin_outs(log);
            }
        }
        return;
    }
    if (sent >= limit || !atomic_load(&idle)) return;
    unsigned int epoch = atomic_load(&idle_epoch);
    if (epoch == used_epoch) return;
    unsigned int expected = 0;
    if (!atomic_compare_exchange_strong(&pending, &expected, 1)) return;
    if (!atomic_load(&idle)) { atomic_store(&pending, 0); return; }
    int result = write32(0xfee00000, interrupt_vector);
    if (result != 0) atomic_store(&pending, 0);
    else { used_epoch = epoch; sent++; if (atomic_load(&holding)) qemu_plugin_outs("pouf MSI during idle callback\n"); }
    char log[80];
    snprintf(log, sizeof log, "pouf BSP MSI result=%d\n", result);
    qemu_plugin_outs(log);
}

static int highest_isr(void) {
    for (int bank = 7; bank >= 0; bank--) {
        GByteArray *array = g_byte_array_new();
        int result = qemu_plugin_read_memory_hwaddr(0xfee00100 + (uint64_t)bank * 16, array, 4);
        uint8_t *data = g_byte_array_free(array, 0);
        if (result != 0 || !data) { if (data) g_free(data); return -1; }
        uint32_t bits = (uint32_t)data[0] | (uint32_t)data[1] << 8 |
                        (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
        g_free(data);
        if (bits != 0) {
            for (int bit = 31; bit >= 0; bit--) {
                if (bits & ((uint32_t)1 << bit)) return bank * 32 + bit;
            }
        }
    }
    return -1;
}

static void on_interrupt(unsigned int vp, int type, uint64_t from, uint64_t to, void *unused) {
    (void)from; (void)to; (void)unused;
    if (vp == 1 && ap_irq && type == 1 && atomic_load(&ap_pending) && highest_isr() == interrupt_vector) {
        atomic_store(&ap_pending, 0);
        qemu_plugin_outs("pouf AP interrupt vector=0xf3\n");
        return;
    }
    if (vp != 0 || type != 1 || !atomic_load(&pending) || highest_isr() != interrupt_vector) return;
    char vector_log[64];
    snprintf(vector_log, sizeof vector_log, "pouf BSP interrupt vector=0x%02x\n", interrupt_vector);
    qemu_plugin_outs(vector_log);
    if (auto_eoi) {
        int result = write32(0xfee000b0, 0);
        char log[80];
        snprintf(log, sizeof log, "pouf BSP EOI result=%d\n", result);
        qemu_plugin_outs(log);
        if (result != 0) return;
    }
    atomic_fetch_add(&bsp_entries, 1);
    atomic_store(&pending, 0);
}

// Inject before HLT executes, without skipping or replacing the instruction.
// The guest's normal interrupt and HLT return semantics remain observable.
static void on_hlt(unsigned int vp, void *unused) {
    (void)unused;
    if (vp != 0 || !atomic_load(&self_ready) || sent >= limit) return;
    unsigned int expected = 0;
    if (!atomic_compare_exchange_strong(&pending, &expected, 1)) return;
    int result = write32(0xfee00000, interrupt_vector);
    if (result) atomic_store(&pending, 0);
    else sent++;
    char log[80];
    snprintf(log, sizeof log, "pouf BSP HLT MSI result=%d\n", result);
    qemu_plugin_outs(log);
}

static void on_translation(struct plugin_tb *tb, void *unused) {
    (void)unused;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        unsigned char op[4];
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (inject_on_hlt && pc >= UINT64_C(0xffff800000000000) &&
            qemu_plugin_insn_data(insn, op, 1) == 1 && op[0] == 0xf4) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_hlt, 0, NULL);
        }
        if (pc >= 0x9000 && pc < 0x9200 &&
            qemu_plugin_insn_data(insn, op, sizeof op) == sizeof op &&
            op[0] == 0x0f && op[1] == 0x1f && op[2] == 0x46 && op[3] == 0x5a) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, inject, 0, NULL);
        }
    }
}

__attribute__((visibility("default"))) int qemu_plugin_install(plugin_id id, const void *info, int argc, char **argv) {
    (void)info;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "auto-eoi=on") == 0) auto_eoi = 1;
        else if (strcmp(argv[i], "hold-idle=on") == 0) hold_idle = 1;
        else if (strcmp(argv[i], "short-hold=on") == 0) short_hold = 1;
        else if (strcmp(argv[i], "high-vector=on") == 0) interrupt_vector = 0xf3;
        else if (strcmp(argv[i], "self-inject=on") == 0) self_inject = 1;
        else if (strcmp(argv[i], "halt-ap=on") == 0) halt_ap = 1;
        else if (strcmp(argv[i], "inject-on-hlt=on") == 0) inject_on_hlt = 1;
        else if (strcmp(argv[i], "poll-before-inject=on") == 0) poll_before_inject = 1;
        else if (strcmp(argv[i], "wait-timer-mask=on") == 0) wait_timer_mask = 1;
        else if (strcmp(argv[i], "ap-irq=on") == 0) ap_irq = 1;
        else if (strcmp(argv[i], "repeat=200") == 0) limit = 200;
        else return -1;
    }
    if ((halt_ap && !self_inject) || (short_hold && !hold_idle) ||
        (inject_on_hlt && !self_inject) ||
        (poll_before_inject && (!self_inject || inject_on_hlt)) ||
        (wait_timer_mask && (!self_inject || inject_on_hlt)) ||
        (ap_irq && (!self_inject || halt_ap || !wait_timer_mask || interrupt_vector != 0xf3 || limit != 200))) return -1;
    qemu_plugin_register_vcpu_tb_trans_cb(id, on_translation, NULL);
    qemu_plugin_register_vcpu_idle_cb(id, on_idle, NULL);
    qemu_plugin_register_vcpu_resume_cb(id, on_resume, NULL);
    qemu_plugin_register_vcpu_discon_cb(id, 1, on_interrupt, NULL);
    return 0;
}
