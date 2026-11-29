/* SPDX-License-Identifier: GPL-2.0-or-later
 * Experimental single-VP x64 Hyper-V transport under TCG.
 * Reuses QEMU's SynIC message/event machinery with emulated APIC delivery.
 */
#include "qemu/osdep.h"
#include "cpu.h"
#include "pouf-hyperv.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "qemu/rcu.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"
#include "exec/helper-proto.h"
#include "tcg/helper-tcg.h"
#include "hw/boards.h"
#include "hw/i386/apic.h"
#include "hw/hyperv/hyperv.h"
#include "migration/blocker.h"
#include "sysemu/tcg.h"

#define HV_GUEST_OS_ID 0x40000000u
#define HV_HYPERCALL 0x40000001u
#define HV_VP_INDEX 0x40000002u
#define HV_TIME_REF_COUNT 0x40000020u
#define HV_SCONTROL 0x40000080u
#define HV_SVERSION 0x40000081u
#define HV_SIEFP 0x40000082u
#define HV_SIMP 0x40000083u
#define HV_EOM 0x40000084u
#define HV_SINT0 0x40000090u
#define SINT_MASKED (1ull << 16)

bool pouf_hv_enabled(CPUX86State *env)
{
    return tcg_enabled() && env_archcpu(env)->pouf_hyperv_tcg;
}

bool pouf_hv_cpuid(CPUX86State *env, uint32_t leaf,
                    uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    if (!pouf_hv_enabled(env) || leaf < 0x40000000 || leaf > 0x4000ffff) {
        return false;
    }
    *a = *b = *c = *d = 0;
    switch (leaf) {
    case 0x40000000:
        *a = 0x40000005;
        *b = 0x7263694d; *c = 0x666f736f; *d = 0x76482074;
        break;
    case 0x40000001:
        *a = 0x31237648;
        break;
    case 0x40000002:
        if (env->msr_hv_guest_os_id) {
            *a = 17763; *b = 10 << 16;
        }
        break;
    case 0x40000003:
        *a = (1u << 1) | (1u << 2) | (1u << 5) | (1u << 6);
        *b = (1u << 4) | (1u << 5); /* PostMessage, SignalEvent */
        break;
    case 0x40000004:
        *a = 1u << 9; /* AutoEOI is not implemented. */
        break;
    case 0x40000005:
        *a = *b = 1;
        break;
    }
    return true;
}

bool pouf_hv_realize(X86CPU *cpu, Error **errp)
{
    MachineState *machine = MACHINE(qdev_get_machine());
    if (!cpu->pouf_hyperv_tcg) {
        return true;
    }
    if (!tcg_enabled() || machine->smp.max_cpus != 1) {
        error_setg(errp, "Pouf Hyper-V TCG bootstrap requires TCG and one vCPU");
        return false;
    }
    if (cpu->hyperv_features) {
        error_setg(errp, "Pouf Hyper-V TCG bootstrap does not accept hv-* features");
        return false;
    }
    if (!(cpu->env.features[FEAT_1_ECX] & CPUID_EXT_HYPERVISOR) ||
        !(cpu->env.features[FEAT_1_EDX] & CPUID_APIC) || cpu->apic_id > 254) {
        error_setg(errp, "Pouf Hyper-V TCG requires hypervisor=on and a local xAPIC");
        return false;
    }
    error_setg(&cpu->pouf_hyperv_blocker,
               "Pouf Hyper-V TCG bootstrap is not migratable");
    if (migrate_add_blocker(&cpu->pouf_hyperv_blocker, errp) < 0) {
        return false;
    }
    hyperv_synic_add(CPU(cpu));
    return true;
}

void pouf_hv_unrealize(X86CPU *cpu)
{
    if (cpu->pouf_hyperv_blocker) {
        migrate_del_blocker(&cpu->pouf_hyperv_blocker);
    }
}

void pouf_hv_reset(X86CPU *cpu)
{
    unsigned i;
    for (i = 0; i < HV_SINT_COUNT; i++) {
        cpu->env.msr_hv_synic_sint[i] = SINT_MASKED;
    }
    hyperv_synic_reset(CPU(cpu));
}

int pouf_hv_inject(CPUX86State *env, unsigned sint)
{
    X86CPU *cpu = env_archcpu(env);
    bool locked = qemu_mutex_iothread_locked();
    int result = 0;
    uint64_t config;
    if (sint >= HV_SINT_COUNT) {
        return -EINVAL;
    }
    if (!locked) {
        qemu_mutex_lock_iothread();
    }
    config = env->msr_hv_synic_sint[sint];
    if (!(env->msr_hv_synic_control & 1)) {
        result = -ENXIO;
    } else if (!(config & SINT_MASKED)) {
        if ((config & 0xff) < 16) {
            result = -EINVAL;
        } else {
            apic_deliver_irq(cpu->apic_id, 0, 0, config & 0xff, 0);
        }
    }
    if (!locked) {
        qemu_mutex_unlock_iothread();
    }
    return result;
}

static void pouf_hv_refresh(CPUX86State *env)
{
    unsigned i;
    for (i = 0; i < HV_SINT_COUNT; i++) {
        if (hyperv_synic_pending(env_cpu(env), i)) {
            pouf_hv_inject(env, i);
        }
    }
}

bool pouf_hv_read_msr(CPUX86State *env, uint32_t reg, uint64_t *value)
{
    if (reg >= HV_SINT0 && reg < HV_SINT0 + HV_SINT_COUNT) {
        *value = env->msr_hv_synic_sint[reg - HV_SINT0];
        return true;
    }
    switch (reg) {
    case HV_GUEST_OS_ID: *value = env->msr_hv_guest_os_id; break;
    case HV_HYPERCALL: *value = env->msr_hv_hypercall; break;
    case HV_VP_INDEX: *value = 0; break;
    case HV_TIME_REF_COUNT: *value = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) / 100; break;
    case HV_SCONTROL: *value = env->msr_hv_synic_control; break;
    case HV_SVERSION: *value = 1; break;
    case HV_SIEFP: *value = env->msr_hv_synic_evt_page; break;
    case HV_SIMP: *value = env->msr_hv_synic_msg_page; break;
    case HV_EOM: *value = 0; break;
    default: return false;
    }
    return true;
}

/* BQL is held. Validate normal writable RAM before any host memory access. */
static bool pouf_hv_ram(CPUX86State *env, uint64_t gpa, size_t size)
{
    X86CPU *cpu = env_archcpu(env);
    hwaddr addr = gpa, left = size;
    unsigned pieces = 0;
    if (!size || size > 4096 || gpa > UINT64_MAX - (size - 1) ||
        (cpu->phys_bits < 64 && ((gpa + size - 1) >> cpu->phys_bits))) {
        return false;
    }
    RCU_READ_LOCK_GUARD();
    while (left) {
        hwaddr xlat, len = left;
        MemoryRegion *mr;
        if (++pieces > 64) {
            return false;
        }
        mr = address_space_translate(&address_space_memory, addr, &xlat,
                                     &len, true, MEMTXATTRS_UNSPECIFIED);
        if (!len || !memory_region_is_ram(mr) || mr->readonly ||
            memory_region_is_rom(mr) || memory_region_is_romd(mr) ||
            memory_region_is_ram_device(mr)) {
            return false;
        }
        addr += len;
        left -= len;
    }
    return true;
}

static bool pouf_hv_page_free(CPUX86State *env, uint32_t reg, uint64_t gpa)
{
    uint64_t values[] = {env->msr_hv_hypercall, env->msr_hv_synic_msg_page,
                         env->msr_hv_synic_evt_page};
    uint32_t regs[] = {HV_HYPERCALL, HV_SIMP, HV_SIEFP};
    unsigned i;
    for (i = 0; i < ARRAY_SIZE(values); i++) {
        if (regs[i] != reg && (values[i] & 1) && (values[i] & ~0xfffull) == gpa) {
            return false;
        }
    }
    return true;
}

static bool pouf_hv_write_locked(CPUX86State *env, uint32_t reg, uint64_t value)
{
    uint64_t gpa = value & ~0xfffull;
    if (reg >= HV_SINT0 && reg < HV_SINT0 + HV_SINT_COUNT) {
        if (value & ~(SINT_MASKED | 0xffull) ||
            (!(value & SINT_MASKED) && (value & 0xff) < 16)) {
            return false;
        }
        env->msr_hv_synic_sint[reg - HV_SINT0] = value;
        pouf_hv_refresh(env);
        return true;
    }
    switch (reg) {
    case HV_GUEST_OS_ID:
        env->msr_hv_guest_os_id = value;
        if (!value) {
            env->msr_hv_hypercall &= ~1ull;
        }
        return true;
    case HV_HYPERCALL:
        if (value & 2) {
            return false;
        }
        value &= ~0xffeull;
        if (!env->msr_hv_guest_os_id) {
            value &= ~1ull;
        }
        if (value & 1) {
            uint8_t page[4096];
            MemTxAttrs attrs = MEMTXATTRS_UNSPECIFIED;
            if (!pouf_hv_page_free(env, reg, gpa) || !pouf_hv_ram(env, gpa, 4096)) {
                return false;
            }
            memset(page, 0xcc, sizeof(page));
            page[0] = 0x0f; page[1] = 0x01; page[2] = 0xc1; page[3] = 0xc3;
            attrs.memory = true;
            if (address_space_write(&address_space_memory, gpa, attrs,
                                    page, sizeof(page)) != MEMTX_OK) {
                return false;
            }
        }
        env->msr_hv_hypercall = value;
        return true;
    case HV_SCONTROL:
        if (value & ~1ull) {
            return false;
        }
        env->msr_hv_synic_control = value;
        break;
    case HV_SIEFP:
    case HV_SIMP:
        value &= ~0xffeull;
        if ((value & 1) && (!gpa || !pouf_hv_page_free(env, reg, gpa) ||
                           !pouf_hv_ram(env, gpa, 4096))) {
            return false;
        }
        if (reg == HV_SIEFP) {
            env->msr_hv_synic_evt_page = value;
        } else {
            env->msr_hv_synic_msg_page = value;
        }
        break;
    case HV_EOM:
        if (value) {
            return false;
        }
        hyperv_synic_eom(env_cpu(env));
        return true;
    default:
        return false;
    }
    hyperv_synic_update(env_cpu(env), env->msr_hv_synic_control & 1,
                       (env->msr_hv_synic_msg_page & 1) ?
                       env->msr_hv_synic_msg_page & ~0xfffull : 0,
                       (env->msr_hv_synic_evt_page & 1) ?
                       env->msr_hv_synic_evt_page & ~0xfffull : 0);
    pouf_hv_refresh(env);
    return true;
}

bool pouf_hv_write_msr(CPUX86State *env, uint32_t reg, uint64_t value)
{
    bool locked = qemu_mutex_iothread_locked();
    bool result;
    if (!locked) {
        qemu_mutex_lock_iothread();
    }
    result = pouf_hv_write_locked(env, reg, value);
    if (!locked) {
        qemu_mutex_unlock_iothread();
    }
    return result;
}

/* TLFS HV_STATUS_INVALID_CONNECTION_ID (datatypes/hv_status). */
#define POUF_HV_STATUS_INVALID_CONNECTION_ID 0x0012
#define POUF_HV_MSG_HANDLERS 8

/*
 * PostMessage connections are routed here rather than through a helper that
 * takes the input GPA: such a helper would fetch the message from guest
 * memory again after the snapshot below was validated, and a concurrent
 * writer could change payload_size in between. Handlers receive the single
 * validated copy. The table is accessed only with the BQL held.
 */
static struct {
    uint32_t conn_id;
    PoufHvMsgHandler handler;
    void *opaque;
} pouf_hv_msg_handlers[POUF_HV_MSG_HANDLERS];

int pouf_hv_set_msg_handler(uint32_t conn_id, PoufHvMsgHandler handler,
                             void *opaque)
{
    unsigned i, slot = POUF_HV_MSG_HANDLERS;
    assert(qemu_mutex_iothread_locked());
    if (conn_id & ~HV_CONNECTION_ID_MASK) {
        return -EINVAL;
    }
    for (i = 0; i < POUF_HV_MSG_HANDLERS; i++) {
        if (pouf_hv_msg_handlers[i].handler &&
            pouf_hv_msg_handlers[i].conn_id == conn_id) {
            if (handler) {
                return -EEXIST;
            }
            pouf_hv_msg_handlers[i].handler = NULL;
            pouf_hv_msg_handlers[i].opaque = NULL;
            return 0;
        }
        if (!pouf_hv_msg_handlers[i].handler && slot == POUF_HV_MSG_HANDLERS) {
            slot = i;
        }
    }
    if (!handler) {
        return -ENOENT;
    }
    if (slot == POUF_HV_MSG_HANDLERS) {
        return -ENOSPC;
    }
    pouf_hv_msg_handlers[slot].conn_id = conn_id;
    pouf_hv_msg_handlers[slot].handler = handler;
    pouf_hv_msg_handlers[slot].opaque = opaque;
    return 0;
}

/* BQL is held. msg is the validated host copy of the guest's input. */
static uint16_t pouf_hv_post_message(const struct hyperv_post_message_input *msg)
{
    unsigned i;
    for (i = 0; i < POUF_HV_MSG_HANDLERS; i++) {
        if (pouf_hv_msg_handlers[i].handler &&
            pouf_hv_msg_handlers[i].conn_id == msg->connection_id) {
            return pouf_hv_msg_handlers[i].handler(msg,
                                                    pouf_hv_msg_handlers[i].opaque);
        }
    }
    return POUF_HV_STATUS_INVALID_CONNECTION_ID;
}

static uint16_t pouf_hv_dispatch(CPUX86State *env, uint64_t control)
{
    uint16_t call = control & 0xffff;
    bool fast = control & HV_HYPERCALL_FAST;
    uint64_t param = env->regs[R_EDX];
    size_t size;
    MemTxAttrs attrs = MEMTXATTRS_UNSPECIFIED;
    struct hyperv_post_message_input snapshot;
    if (call != HV_POST_MESSAGE && call != HV_SIGNAL_EVENT) {
        return HV_STATUS_INVALID_HYPERCALL_CODE;
    }
    if (call == HV_POST_MESSAGE && fast) {
        return HV_STATUS_INVALID_HYPERCALL_CODE;
    }
    if (!fast) {
        size = call == HV_POST_MESSAGE ? sizeof(snapshot) : 8;
        if ((param & 7) || (param & 4095) > 4096 - size) {
            return HV_STATUS_INVALID_ALIGNMENT;
        }
        if (!pouf_hv_ram(env, param, size)) {
            return HV_STATUS_INSUFFICIENT_MEMORY;
        }
        if (call == HV_POST_MESSAGE) {
            attrs.memory = true;
            if (address_space_read(&address_space_memory, param, attrs,
                                   &snapshot, sizeof(snapshot)) != MEMTX_OK) {
                return HV_STATUS_INSUFFICIENT_MEMORY;
            }
            if (snapshot._reserved || snapshot.payload_size > HV_MESSAGE_PAYLOAD_SIZE ||
                (snapshot.connection_id & ~HV_CONNECTION_ID_MASK)) {
                return HV_STATUS_INVALID_HYPERCALL_INPUT;
            }
            /* Deliver the validated copy; never refetch from guest memory. */
            return pouf_hv_post_message(&snapshot);
        }
    }
    return hyperv_hcall_signal_event(param, fast);
}

void helper_pouf_hypercall(CPUX86State *env)
{
    uint64_t control;
    bool locked;
    if (!pouf_hv_enabled(env) || !(env->hflags & HF_PE_MASK) ||
        !(env->hflags & HF_CS64_MASK) || (env->hflags & HF_CPL_MASK) ||
        !env->msr_hv_guest_os_id || !(env->msr_hv_hypercall & 1)) {
        raise_exception_ra(env, EXCP06_ILLOP, GETPC());
    }
    control = env->regs[R_ECX];
    if (control & ~0x1ffffull) {
        env->regs[R_EAX] = HV_STATUS_INVALID_HYPERCALL_INPUT;
        return;
    }
    locked = qemu_mutex_iothread_locked();
    if (!locked) {
        qemu_mutex_lock_iothread();
    }
    env->regs[R_EAX] = pouf_hv_dispatch(env, control);
    if (!locked) {
        qemu_mutex_unlock_iothread();
    }
}
