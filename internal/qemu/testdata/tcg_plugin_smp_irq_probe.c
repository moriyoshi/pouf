// Independent synthetic QEMU plugin experiment, not a VMBus backend.
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t plugin_id;
typedef struct _GByteArray GByteArray;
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
static unsigned int used_epoch, sent;
static int auto_eoi;

static int write32(uint64_t address, uint32_t value) {
    uint8_t data[] = {value, value >> 8, value >> 16, value >> 24};
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, data, sizeof data);
    int result = qemu_plugin_write_memory_hwaddr(address, array);
    g_byte_array_unref(array);
    return result;
}

static void on_idle(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 1) {
        atomic_fetch_add(&idle_epoch, 1);
        atomic_store(&idle, 1);
    }
}
static void on_resume(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 1) {
        atomic_store(&idle, 0);
        if (atomic_load(&pending)) qemu_plugin_outs("pouf AP1 resumed with MSI pending\n");
    }
}

static void inject(unsigned int vp, void *unused) {
    (void)unused;
    if (vp != 0 || sent >= 2 || !atomic_load(&idle)) return;
    unsigned int epoch = atomic_load(&idle_epoch);
    if (epoch == used_epoch) return;
    unsigned int expected = 0;
    if (!atomic_compare_exchange_strong(&pending, &expected, 1)) return;
    if (!atomic_load(&idle)) { atomic_store(&pending, 0); return; }
    int result = write32(0xfee01000, 0x51);
    if (result != 0) atomic_store(&pending, 0);
    else { used_epoch = epoch; sent++; }
    char log[80];
    snprintf(log, sizeof log, "pouf AP1 MSI result=%d\n", result);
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
    if (vp != 1 || type != 1 || !atomic_load(&pending) || highest_isr() != 0x51) return;
    qemu_plugin_outs("pouf AP1 interrupt vector=0x51\n");
    if (auto_eoi) {
        int result = write32(0xfee000b0, 0);
        char log[80];
        snprintf(log, sizeof log, "pouf AP1 EOI result=%d\n", result);
        qemu_plugin_outs(log);
        if (result != 0) return;
    }
    atomic_store(&pending, 0);
}

static void on_translation(struct plugin_tb *tb, void *unused) {
    (void)unused;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        unsigned char op[4];
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (pc >= 0x7c00 && pc < 0x7e00 &&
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
        else return -1;
    }
    qemu_plugin_register_vcpu_tb_trans_cb(id, on_translation, NULL);
    qemu_plugin_register_vcpu_idle_cb(id, on_idle, NULL);
    qemu_plugin_register_vcpu_resume_cb(id, on_resume, NULL);
    qemu_plugin_register_vcpu_discon_cb(id, 1, on_interrupt, NULL);
    return 0;
}
