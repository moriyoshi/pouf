// Controlled public-plugin x2APIC experiment for tcg_plugin_x2apic_probe.S.
// The guest supplies the trampoline and its data slots. Not a VM backend.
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
extern int qemu_plugin_write_memory_hwaddr(uint64_t, GByteArray *);
extern void qemu_plugin_register_vcpu_tb_trans_cb(plugin_id, void (*)(struct plugin_tb *, void *), void *);
extern void qemu_plugin_register_vcpu_tb_exec_cb(struct plugin_tb *, void (*)(unsigned int, void *), int, void *);
extern void qemu_plugin_register_vcpu_discon_cb(plugin_id, int, void (*)(unsigned int, int, uint64_t, uint64_t, void *), void *);
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern uint64_t qemu_plugin_tb_vaddr(const struct plugin_tb *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct plugin_insn *, void (*)(unsigned int, void *), int, void *);
extern void qemu_plugin_set_pc(uint64_t);
extern void qemu_plugin_outs(const char *);

__attribute__((visibility("default"))) int qemu_plugin_version = 7;
static int redirect, priority, pending, nmi_mode, unsafe_nested, active, nmi_sent;
static uint64_t return_pc;

static int write_bytes(uint64_t address, const uint8_t *data, unsigned int size) {
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, data, size);
    int result = qemu_plugin_write_memory_hwaddr(address, array);
    g_byte_array_unref(array);
    return result;
}

static void inject(unsigned int vp, void *unused) {
    (void)unused;
    if (vp != 0 || (pending && redirect)) return;
    if (nmi_mode) {
        const uint8_t enabled[4] = {1, 0, 0, 0};
        if (write_bytes(0x708, enabled, sizeof enabled)) return;
    }
    uint8_t low[4] = {0x51, 0, 0, 0};
    pending = 1;
    if (write_bytes(0xfee00000, low, sizeof low)) { pending = 0; return; }
    qemu_plugin_outs("pouf x2 MSI injected\n");
    if (priority) {
        uint8_t high[4] = {0x61, 0, 0, 0};
        if (!write_bytes(0xfee00000, high, sizeof high)) qemu_plugin_outs("pouf x2 higher MSI injected\n");
    }
}

static void acknowledged(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 0 && pending) {
        pending = 0;
        qemu_plugin_outs("pouf x2 guest trampoline acknowledged\n");
    }
}

static void high_in_service(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 0) qemu_plugin_outs("pouf x2 higher vector remains in service\n");
}

static void nmi_received(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 0) qemu_plugin_outs("pouf x2 nested NMI handler entered\n");
}

static void trampoline_done(unsigned int vp, void *unused) {
    (void)unused;
    if (vp != 0 || !nmi_mode || !active || !pending || nmi_sent >= 2) return;
    const uint8_t nmi[4] = {0, 4, 0, 0};
    if (!write_bytes(0xfee00000, nmi, sizeof nmi)) {
        nmi_sent++;
        qemu_plugin_outs("pouf x2 nested NMI injected\n");
    }
}

static void on_block(unsigned int vp, void *encoded) {
    uint64_t pc = (uint64_t)(uintptr_t)encoded;
    if (vp == 0 && active && pc == return_pc) {
        active = 0;
        return_pc = 0;
    }
}

static void interrupt(unsigned int vp, int type, uint64_t from, uint64_t to, void *unused) {
    (void)from; (void)unused;
    if (vp != 0 || type != 1 || !pending || !redirect) return;
    if (active && !unsafe_nested) {
        qemu_plugin_outs("pouf x2 nested interrupt not redirected\n");
        return;
    }
    uint8_t args[9];
    for (unsigned i = 0; i < 8; i++) args[i] = (uint8_t)(to >> (8 * i));
    args[8] = 0x51;
    if (write_bytes(0x8280, args, sizeof args)) return;
    active = 1;
    return_pc = to;
    qemu_plugin_outs("pouf x2 interrupt redirected\n");
    qemu_plugin_set_pc(0x8200);
}

static void translate(struct plugin_tb *tb, void *unused) {
    (void)unused;
    qemu_plugin_register_vcpu_tb_exec_cb(tb, on_block, 0, (void *)(uintptr_t)qemu_plugin_tb_vaddr(tb));
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint8_t op[4];
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (pc >= 0x7c00 && pc < 0x8400 && qemu_plugin_insn_data(insn, op, sizeof op) == sizeof op &&
            op[0] == 0x0f && op[1] == 0x1f && op[2] == 0x46) {
            if (op[3] == 0x5a) qemu_plugin_register_vcpu_insn_exec_cb(insn, inject, 0, NULL);
            if (op[3] == 0x5b) qemu_plugin_register_vcpu_insn_exec_cb(insn, acknowledged, 0, NULL);
            if (op[3] == 0x5c && pc < 0x8200) qemu_plugin_register_vcpu_insn_exec_cb(insn, high_in_service, 0, NULL);
            if (op[3] == 0x5c && pc >= 0x8200) qemu_plugin_register_vcpu_insn_exec_cb(insn, trampoline_done, 0, NULL);
            if (op[3] == 0x5e && pc < 0x8200) qemu_plugin_register_vcpu_insn_exec_cb(insn, nmi_received, 0, NULL);
        }
    }
}

__attribute__((visibility("default"))) int qemu_plugin_install(plugin_id id, const void *info, int argc, char **argv) {
    (void)info;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "redirect=on") == 0) redirect = 1;
        else if (strcmp(argv[i], "priority=on") == 0) priority = 1;
        else if (strcmp(argv[i], "nmi=on") == 0) nmi_mode = 1;
        else if (strcmp(argv[i], "unsafe=on") == 0) unsafe_nested = 1;
        else return -1;
    }
    if ((priority && !redirect) || (nmi_mode && !priority) || (unsafe_nested && !nmi_mode)) return -1;
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    if (redirect) qemu_plugin_register_vcpu_discon_cb(id, 1, interrupt, NULL);
    return 0;
}
