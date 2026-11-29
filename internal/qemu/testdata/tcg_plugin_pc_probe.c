// Standalone diagnostic using the documented QEMU plugin API. It skips the
// target instruction and an adjacent fault guard; it does not implement MSRs.
#include <stddef.h>
#include <stdint.h>

typedef uint64_t plugin_id;
struct plugin_tb;
struct plugin_insn;
extern void qemu_plugin_register_vcpu_tb_trans_cb(plugin_id, void (*)(struct plugin_tb *, void *), void *);
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct plugin_insn *, void (*)(unsigned int, void *), int, void *);
extern void qemu_plugin_set_pc(uint64_t);
extern void qemu_plugin_outs(const char *);

__attribute__((visibility("default"))) int qemu_plugin_version = 7;

static void on_insn(unsigned int vp, void *unused) {
    (void)vp; (void)unused;
    qemu_plugin_outs("pouf plugin intercepted WRMSR\n");
    qemu_plugin_set_pc(0x7c13);
}

static void on_translation(struct plugin_tb *tb, void *unused) {
    (void)unused;
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        unsigned char op[2];
        if (qemu_plugin_insn_vaddr(insn) == 0x7c0f &&
            qemu_plugin_insn_data(insn, op, sizeof op) == sizeof op &&
            op[0] == 0x0f && op[1] == 0x30) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_insn, 3, NULL);
        }
    }
}

__attribute__((visibility("default"))) int qemu_plugin_install(plugin_id id, const void *info, int argc, char **argv) {
    (void)info; (void)argc; (void)argv;
    qemu_plugin_register_vcpu_tb_trans_cb(id, on_translation, NULL);
    return 0;
}
