// Synthetic APIC delivery experiment using documented QEMU plugin APIs. The
// injection markers are specific to tcg_plugin_irq_probe.S; this is not a
// general interrupt injector or a VMBus implementation.
#include <stddef.h>
#include <stdint.h>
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
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct plugin_insn *, void (*)(unsigned int, void *), int, void *);
extern int qemu_plugin_write_memory_hwaddr(uint64_t, GByteArray *);
extern int qemu_plugin_read_memory_hwaddr(uint64_t, GByteArray *, size_t);
extern void qemu_plugin_register_vcpu_discon_cb(plugin_id, int, void (*)(unsigned int, int, uint64_t, uint64_t, void *), void *);
extern void qemu_plugin_outs(const char *);

__attribute__((visibility("default"))) int qemu_plugin_version = 7;
static int auto_eoi;
static int priority_test;
static unsigned int pending;

static void eoi(unsigned int vp, void *unused) {
    (void)vp; (void)unused;
    uint8_t data[] = {0, 0, 0, 0};
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, data, sizeof data);
    int result = qemu_plugin_write_memory_hwaddr(0xfee000b0, array);
    g_byte_array_unref(array);
    char log[80];
    snprintf(log, sizeof log, "pouf eoi write result=%d\n", result);
    qemu_plugin_outs(log);
}

static void inject(unsigned int vp, void *unused) {
    (void)vp; (void)unused;
    uint8_t data[] = {0x51, 0x00, 0x00, 0x00};
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, data, sizeof data);
    pending++;
    int result = qemu_plugin_write_memory_hwaddr(0xfee00000, array);
    if (result != 0) pending--;
    g_byte_array_unref(array);
    char log[80];
    snprintf(log, sizeof log, "pouf msi write result=%d\n", result);
    qemu_plugin_outs(log);
    if (priority_test) {
        uint8_t high[] = {0x61, 0, 0, 0};
        array = g_byte_array_new();
        g_byte_array_append(array, high, sizeof high);
        result = qemu_plugin_write_memory_hwaddr(0xfee00000, array);
        g_byte_array_unref(array);
        snprintf(log, sizeof log, "pouf higher MSI write result=%d\n", result);
        qemu_plugin_outs(log);
    }
}

// At an interrupt transition the LAPIC ISR identifies accepted vectors. EOI
// affects its highest-priority entry, so never acknowledge a lower vector on
// the strength of a pending MSI alone. This fixture uses a single VP/vector.
static void on_interrupt(unsigned int vp, int type, uint64_t from, uint64_t to, void *unused) {
    (void)from; (void)to; (void)unused;
    if (!auto_eoi || type != 1 || pending == 0) return;
    int highest = -1;
    for (int bank = 7; bank >= 0; bank--) {
        GByteArray *array = g_byte_array_new();
        int result = qemu_plugin_read_memory_hwaddr(0xfee00100 + (uint64_t)bank * 16, array, 4);
        uint8_t *data = g_byte_array_free(array, 0);
        if (result != 0 || !data) {
            if (data) g_free(data);
            qemu_plugin_outs("pouf APIC ISR read failed\n");
            return;
        }
        uint32_t bits = (uint32_t)data[0] | (uint32_t)data[1] << 8 |
                        (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
        g_free(data);
        if (bits != 0) {
            for (int bit = 31; bit >= 0; bit--) {
                if (bits & ((uint32_t)1 << bit)) {
                    highest = bank * 32 + bit;
                    break;
                }
            }
            break;
        }
    }
    if (highest == 0x51) {
        pending--;
        qemu_plugin_outs("pouf interrupt entry vector=0x51\n");
        eoi(vp, NULL);
    } else if (highest == 0x61 && priority_test) {
        qemu_plugin_outs("pouf auto-eoi deferred for higher vector\n");
    }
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
        else if (strcmp(argv[i], "priority-test=on") == 0) priority_test = 1;
        else return -1;
    }
    if (priority_test && !auto_eoi) return -1;
    qemu_plugin_register_vcpu_tb_trans_cb(id, on_translation, NULL);
    if (auto_eoi) qemu_plugin_register_vcpu_discon_cb(id, 1, on_interrupt, NULL);
    return 0;
}
