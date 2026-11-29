// Bounded public-plugin experiment. It is not a VM backend or an idle timer.
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>

typedef uint64_t plugin_id;
typedef struct _GByteArray GByteArray;
struct plugin_tb;
struct plugin_insn;
extern GByteArray *g_byte_array_new(void);
extern GByteArray *g_byte_array_append(GByteArray *, const uint8_t *, unsigned int);
extern void g_byte_array_unref(GByteArray *);
extern void qemu_plugin_register_vcpu_tb_trans_cb(plugin_id, void (*)(struct plugin_tb *, void *), void *);
extern void qemu_plugin_register_vcpu_idle_cb(plugin_id, void (*)(unsigned int, void *), void *);
extern size_t qemu_plugin_tb_n_insns(const struct plugin_tb *);
extern struct plugin_insn *qemu_plugin_tb_get_insn(const struct plugin_tb *, size_t);
extern size_t qemu_plugin_insn_data(const struct plugin_insn *, void *, size_t);
extern uint64_t qemu_plugin_insn_vaddr(const struct plugin_insn *);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct plugin_insn *, void (*)(unsigned int, void *), int, void *);
extern int qemu_plugin_write_memory_hwaddr(uint64_t, GByteArray *);
extern void qemu_plugin_outs(const char *);

__attribute__((visibility("default"))) int qemu_plugin_version = 7;
static int armed, inject, sent, late;
static struct timespec first_idle;

static void arm(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 0) armed = 1;
}

static void halt(unsigned int vp, void *unused) {
    (void)unused;
    if (vp == 0 && armed) qemu_plugin_outs("pouf guest executed HLT\n");
}

static void idle(unsigned int vp, void *unused) {
    (void)unused;
    if (vp != 0 || !armed || sent >= 2) return;
    qemu_plugin_outs("pouf idle callback entered\n");
    if (!inject) return;
    if (late && sent == 0) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return;
        if (first_idle.tv_sec == 0 && first_idle.tv_nsec == 0) first_idle = now;
        int64_t elapsed = (int64_t)(now.tv_sec - first_idle.tv_sec) * INT64_C(1000000000) + now.tv_nsec - first_idle.tv_nsec;
        if (elapsed < INT64_C(500000000)) return;
        qemu_plugin_outs("pouf late idle event ready\n");
    }
    // Bounded delay represents an event arriving after the guest halted.
    // Blocking the vCPU callback is deliberate for this experiment only.
    struct timespec delay = {0, 100000000};
    nanosleep(&delay, NULL);
    const uint8_t data[4] = {0x51, 0, 0, 0};
    GByteArray *array = g_byte_array_new();
    g_byte_array_append(array, data, sizeof data);
    int result = qemu_plugin_write_memory_hwaddr(0xfee00000, array);
    g_byte_array_unref(array);
    if (result == 0) sent++;
    qemu_plugin_outs(result == 0 ? "pouf idle MSI accepted\n" : "pouf idle MSI failed\n");
}

static void translate(struct plugin_tb *tb, void *unused) {
    (void)unused;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint8_t op[4];
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (pc >= 0x7c00 && pc < 0x7e00 &&
            qemu_plugin_insn_data(insn, op, sizeof op) == sizeof op &&
            op[0] == 0x0f && op[1] == 0x1f && op[2] == 0x46 && op[3] == 0x5a)
            qemu_plugin_register_vcpu_insn_exec_cb(insn, arm, 0, NULL);
        else if (pc >= 0x7c00 && pc < 0x7e00 && op[0] == 0xf4)
            qemu_plugin_register_vcpu_insn_exec_cb(insn, halt, 0, NULL);
    }
}

__attribute__((visibility("default"))) int qemu_plugin_install(plugin_id id, const void *info, int argc, char **argv) {
    (void)info;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "inject=on") == 0) inject = 1;
        else if (strcmp(argv[i], "late=on") == 0) late = 1;
        else return -1;
    }
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    qemu_plugin_register_vcpu_idle_cb(id, idle, NULL);
    return 0;
}
