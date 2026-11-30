#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Stage the bounded TCG CPU bootstrap into pristine, pinned QEMU 8.2.2."""
import argparse
import hashlib
from pathlib import Path

PINS = {
    "hw/hyperv/vmbus.c": "2444d3331f1f47b75864a5d41853c7303f4613fdb99b0da14417c0526207cba1",
    "target/i386/kvm/meson.build": "30e64da16915a1a8c5bc5873690b6f10172f0615fe4896513f38f9073490497f",
    "hw/hyperv/hyperv.c": "332bb9e49b1d06944727fcedb991c1bab5ebc560ce7c8c330195ae87054c333d",
    "hw/hyperv/Kconfig": "2d5d815a257b90ef2143657112c1d57058822c9b9a5c437e6366eb2ae9acb9d3",
    "include/hw/hyperv/hyperv.h": "576df6bc67aa826e9103e5c7ac694a40e3f481e0651198c0acef8b5922c2a33d",
    "target/i386/cpu.c": "5f5b56ec10f866303ee017b6e52716499f915522a10b685ada92527b50e104ee",
    "target/i386/cpu.h": "bd417266f6cf623a85ed237cd83c6684fcdaa74a6ba58548c50db2f56a401388",
    "target/i386/tcg/translate.c": "10b174db6de1d1a946a81b172ebaa58ba7af0ea18bed847e2780b3f4f1aaa835",
    "target/i386/tcg/sysemu/misc_helper.c": "b61c82b9817f5617a1d3cefa5e85e70e752e0163ad431ef6da6724b94d874eba",
    "target/i386/tcg/sysemu/tcg-cpu.c": "7a6e7c64ddd96f58edf3f5be037e8aa536d4bf2cdf873a304ccfa94911c3f99c",
    "target/i386/tcg/sysemu/meson.build": "3f50efad08a88b7e41ea39629b0adc827849d2c782000b06643e4101f257bcff",
    "target/i386/helper.h": "3b943d029544c630a94a4425081bc0732b6b4910c99bb47c00edcebd7e1f2679",
    "meson.build": "0b8ce1af30ffeda91bfbd59d40e4d7120e1b0f965ecd2204dae8aadde7c9876a",
    "meson_options.txt": "1289005926f6b04e8157bbc2ae53b72671a59854dd9e301e51887d78a9836479",
}
GUARD = "defined(CONFIG_POUF_HYPERV_TCG) && !defined(CONFIG_USER_ONLY)"


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("missing or ambiguous pinned patch anchor: " + old[:90])
    return text.replace(old, new, 1)


def transformed(loaded):
    result = dict(loaded)
    text = result["target/i386/cpu.c"]
    text = replace_once(text, '#include "tcg/helper-tcg.h"',
                        '#include "tcg/helper-tcg.h"\n#include "pouf-hyperv.h"')
    text = replace_once(text, "    topo_info.dies_per_pkg = env->nr_dies;",
                        f"""#if {GUARD}
    if (pouf_hv_cpuid(env, index, eax, ebx, ecx, edx)) {{
        return;
    }}
#endif

    topo_info.dies_per_pkg = env->nr_dies;""")
    text = replace_once(text, '    DEFINE_PROP_BIT64("hv-relaxed", X86CPU, hyperv_features,',
                        f"""#if {GUARD}
    DEFINE_PROP_BOOL("x-pouf-hyperv-tcg", X86CPU, pouf_hyperv_tcg, false),
#endif
    DEFINE_PROP_BIT64("hv-relaxed", X86CPU, hyperv_features,""")
    text = replace_once(text, "    xcc->parent_unrealize(dev);",
                        f"""#if {GUARD}
    pouf_hv_unrealize(cpu);
#endif
    xcc->parent_unrealize(dev);""")
    text = replace_once(text, "    env->old_exception = -1;", f"""#if {GUARD}
    if (pouf_hv_enabled(env)) {{
        pouf_hv_reset(cpu);
    }}
#endif
    env->old_exception = -1;""")
    result["target/i386/cpu.c"] = text
    result["target/i386/cpu.h"] = replace_once(
        result["target/i386/cpu.h"], "    bool hyperv_synic_kvm_only;",
        "    bool hyperv_synic_kvm_only;\n    bool pouf_hyperv_tcg;\n    Error *pouf_hyperv_blocker;")
    text = result["target/i386/tcg/sysemu/misc_helper.c"]
    text = replace_once(text, '#include "tcg/helper-tcg.h"',
                        '#include "tcg/helper-tcg.h"\n#include "pouf-hyperv.h"')
    wr_start = text.index("void helper_wrmsr(")
    rd_start = text.index("void helper_rdmsr(")
    before, wr, rd = text[:wr_start], text[wr_start:rd_start], text[rd_start:]
    anchor = "    switch ((uint32_t)env->regs[R_ECX]) {"
    wr = replace_once(wr, anchor, f"""#if {GUARD}
    if (pouf_hv_enabled(env) && (uint32_t)env->regs[R_ECX] >= 0x40000000u &&
        (uint32_t)env->regs[R_ECX] <= 0x4000ffffu) {{
        if (!pouf_hv_write_msr(env, env->regs[R_ECX], val)) {{
            goto error;
        }}
        return;
    }}
#endif
{anchor}""")
    rd = replace_once(rd, anchor, f"""#if {GUARD}
    if (pouf_hv_enabled(env) && (uint32_t)env->regs[R_ECX] >= 0x40000000u &&
        (uint32_t)env->regs[R_ECX] <= 0x4000ffffu) {{
        if (!pouf_hv_read_msr(env, env->regs[R_ECX], &val)) {{
            raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
        }}
        goto pouf_msr_done;
    }}
#endif
{anchor}""")
    rd = replace_once(rd, "    env->regs[R_EAX] = (uint32_t)(val);",
                     f"""#if {GUARD}
pouf_msr_done:
#endif
    env->regs[R_EAX] = (uint32_t)(val);""")
    result["target/i386/tcg/sysemu/misc_helper.c"] = before + wr + rd
    text = result["target/i386/tcg/translate.c"]
    text = replace_once(text, '#include "helper-tcg.h"',
                        '#include "helper-tcg.h"\n#include "pouf-hyperv.h"')
    text = replace_once(text, '        case 0xd8: /* VMRUN */', f"""#if {GUARD}
        case 0xc1: /* VMCALL, only for the explicit Pouf TCG bootstrap */
            if (!pouf_hv_enabled(env)) {{
                goto illegal_op;
            }}
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_pouf_hypercall(tcg_env);
            break;
#endif

        case 0xd8: /* VMRUN */""")
    result["target/i386/tcg/translate.c"] = text
    text = result["target/i386/tcg/sysemu/tcg-cpu.c"]
    text = replace_once(text, '#include "tcg/tcg-cpu.h"',
                        '#include "tcg/tcg-cpu.h"\n#include "pouf-hyperv.h"')
    text = replace_once(text, "    return true;", f"""#if {GUARD}
    if (!pouf_hv_realize(cpu, errp)) {{
        return false;
    }}
#endif
    return true;""")
    result["target/i386/tcg/sysemu/tcg-cpu.c"] = text
    result["target/i386/helper.h"] += f"""
#if {GUARD}
DEF_HELPER_1(pouf_hypercall, void, env)
#endif
"""
    result["meson_options.txt"] += """
# Pouf experimental TCG CPU bootstrap.
option('pouf_hyperv_tcg', type: 'boolean', value: false,
       description: 'Experimental single-VP x64 Hyper-V bootstrap under TCG')
"""
    result["meson.build"] = replace_once(result["meson.build"],
        "config_host_data = configuration_data()", """config_host_data = configuration_data()
config_host_data.set('CONFIG_POUF_HYPERV_TCG', get_option('pouf_hyperv_tcg'))""")
    result["target/i386/tcg/sysemu/meson.build"] += """
if get_option('pouf_hyperv_tcg')
  i386_system_ss.add(when: 'CONFIG_TCG', if_true: files('pouf-hyperv.c', 'pouf-synic-test.c'))
endif
"""
    return patch_synic(result)


def patch_synic(result):
    # A duplicate guest GPADL body can arrive after all PFNs were supplied.
    # Ignore it instead of aborting the emulator on an untrusted message.
    result["hw/hyperv/vmbus.c"] = replace_once(
        result["hw/hyperv/vmbus.c"],
        "    assert(num_gfns_left);",
        "    if (!num_gfns_left) {\n        return;\n    }")
    result["target/i386/kvm/meson.build"] = replace_once(
        result["target/i386/kvm/meson.build"],
        "when: 'CONFIG_HYPERV', if_true: files('hyperv.c')",
        "when: ['CONFIG_HYPERV', 'CONFIG_KVM'], if_true: files('hyperv.c')")
    result["hw/hyperv/Kconfig"] = replace_once(
        result["hw/hyperv/Kconfig"], "    depends on KVM\n",
        "    depends on KVM || TCG\n")
    # Keep production VMBus and the upstream assertion-based test device gated
    # until their TCG lifecycle and unmodified-driver integration are accepted.
    for name in ("HYPERV_TESTDEV", "VMBUS"):
        start = result["hw/hyperv/Kconfig"].index("config " + name + "\n")
        stop = result["hw/hyperv/Kconfig"].find("\nconfig ", start + 1)
        if stop < 0:
            stop = len(result["hw/hyperv/Kconfig"])
        before = result["hw/hyperv/Kconfig"][:start]
        block = result["hw/hyperv/Kconfig"][start:stop]
        after = result["hw/hyperv/Kconfig"][stop:]
        block = replace_once(block, "depends on HYPERV", "depends on HYPERV && KVM")
        result["hw/hyperv/Kconfig"] = before + block + after
    header = result["include/hw/hyperv/hyperv.h"]
    header = replace_once(header, "bool hyperv_is_synic_enabled(void);", """bool hyperv_is_synic_enabled(void);
void hyperv_synic_eom(CPUState *cs);
bool hyperv_synic_pending(CPUState *cs, unsigned sint);""")
    result["include/hw/hyperv/hyperv.h"] = header
    text = result["hw/hyperv/hyperv.c"]
    text = replace_once(text, '#include "qom/object.h"', '#include "qom/object.h"\n#include <linux/kvm.h>\n#include "pouf-hyperv.h"')
    text = replace_once(text, "    bool sctl_enabled;", "    bool sctl_enabled;\n    uint64_t generation;")
    text = replace_once(text, "    QLIST_INIT(&synic->sint_routes);", "    synic->generation = 1;\n    QLIST_INIT(&synic->sint_routes);")
    text = replace_once(text, "static void synic_reset(DeviceState *dev)", "static void synic_reset_routes(SynICState *synic);\n\nstatic void synic_reset(DeviceState *dev)")
    text = replace_once(text, "    assert(QLIST_EMPTY(&synic->sint_routes));", """    if (pouf_hv_enabled(&X86_CPU(synic->cs)->env)) {
        synic_reset_routes(synic);
    } else {
        assert(QLIST_EMPTY(&synic->sint_routes));
    }""")
    text = replace_once(text, "    unsigned refcount;", "    unsigned refcount;\n    uint64_t generation;\n    bool completion_scheduled;")
    text = replace_once(text, "    assert(hyperv_vp_index(cs) == vp_index);", """    if (!cs || hyperv_vp_index(cs) != vp_index) {
        return NULL;
    }""")
    anchor = "static CPUState *hyperv_find_vcpu(uint32_t vp_index)"
    text = replace_once(text, anchor, """
static void synic_reset_routes(SynICState *synic)
{
    HvSintRoute *route;
    assert(synic->generation != UINT64_MAX);
    synic->generation++;
    qemu_mutex_lock(&synic->sint_routes_mutex);
    QLIST_FOREACH(route, &synic->sint_routes, link) {
        if (route->staged_msg &&
            qatomic_read(&route->staged_msg->state) == HV_STAGED_MSG_POSTED) {
            route->staged_msg->status = -ESTALE;
            event_notifier_set(&route->sint_ack_notifier);
        }
    }
    qemu_mutex_unlock(&synic->sint_routes_mutex);
}

bool hyperv_synic_pending(CPUState *cs, unsigned sint)
{
    SynICState *synic = get_synic(cs);
    if (!synic || sint >= HV_SINT_COUNT || !synic->sctl_enabled) {
        return false;
    }
    return (synic->msg_page_addr &&
            synic->msg_page->slot[sint].header.message_type != HV_MESSAGE_NONE) ||
           (synic->event_page_addr &&
            !bitmap_empty(synic->event_page->slot[sint].flags, HV_EVENT_FLAGS_COUNT));
}

void hyperv_synic_eom(CPUState *cs)
{
    SynICState *synic = get_synic(cs);
    HvSintRoute *route;
    if (!synic || !synic->msg_page_addr) {
        return;
    }
    qemu_mutex_lock(&synic->sint_routes_mutex);
    QLIST_FOREACH(route, &synic->sint_routes, link) {
        if (route->staged_msg &&
            route->generation == synic->generation &&
            qatomic_read(&route->staged_msg->state) == HV_STAGED_MSG_POSTED &&
            route->staged_msg->status == -EAGAIN &&
            synic->msg_page->slot[route->sint].header.message_type == HV_MESSAGE_NONE) {
            event_notifier_set(&route->sint_ack_notifier);
        }
    }
    qemu_mutex_unlock(&synic->sint_routes_mutex);
}

""" + anchor)
    text = replace_once(text, "    if (!synic->msg_page_addr) {", """    if (pouf_hv_enabled(&X86_CPU(cs)->env) &&
        (sint_route->generation != synic->generation || !synic->sctl_enabled)) {
        staged_msg->status = -ESTALE;
        goto posted;
    }
    if (!synic->msg_page_addr) {""")
    text = replace_once(text, "    qatomic_set(&staged_msg->state, HV_STAGED_MSG_FREE);",
                        "    qatomic_set(&staged_msg->state, HV_STAGED_MSG_FREE);\n    sint_route->completion_scheduled = false;")
    text = replace_once(text, "    if (!wait_for_sint_ack) {",
                        "    if (!wait_for_sint_ack) {\n        sint_route->completion_scheduled = true;")
    text = replace_once(text, "    event_notifier_test_and_clear(notifier);",
                        """    event_notifier_test_and_clear(notifier);
    if (sint_route->completion_scheduled ||
        qatomic_read(&sint_route->staged_msg->state) != HV_STAGED_MSG_POSTED) {
        return;
    }
    sint_route->completion_scheduled = true;""")
    text = replace_once(text, "    assert(staged_msg);", """    assert(staged_msg);
    if (pouf_hv_enabled(&X86_CPU(sint_route->synic->cs)->env) &&
        sint_route->generation != sint_route->synic->generation) {
        return -ESTALE;
    }""")
    text = replace_once(text, "    if (eventno > HV_EVENT_FLAGS_COUNT) {", """    if (pouf_hv_enabled(&X86_CPU(synic->cs)->env) &&
        sint_route->generation != synic->generation) {
        return -ESTALE;
    }
    if (eventno >= HV_EVENT_FLAGS_COUNT) {""")
    text = replace_once(text, "    cs = hyperv_find_vcpu(vp_index);", """    if (sint >= HV_SINT_COUNT) {
        return NULL;
    }
    cs = hyperv_find_vcpu(vp_index);""")
    text = replace_once(text, "    sint_route->refcount = 1;", "    sint_route->refcount = 1;\n    sint_route->generation = synic->generation;")
    text = replace_once(text, "    if (!synic->sctl_enabled) {", """    if (!kvm_enabled() || pouf_hv_enabled(&X86_CPU(cs)->env) || !synic->sctl_enabled) {""")
    text = replace_once(text, "    if (!sint_route->gsi) {", """    if (pouf_hv_enabled(&X86_CPU(sint_route->synic->cs)->env)) {
        if (sint_route->generation != sint_route->synic->generation) {
            return -ESTALE;
        }
        return pouf_hv_inject(&X86_CPU(sint_route->synic->cs)->env, sint_route->sint);
    }
    if (!sint_route->gsi) {""")
    text = replace_once(text, "    if (!process_event_flags_userspace &&", """    if (!kvm_enabled()) {
        return set_event_flag_handler(conn_id, notifier);
    }
    if (!process_event_flags_userspace &&""")
    result["hw/hyperv/hyperv.c"] = text
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--implementation", required=True, type=Path)
    parser.add_argument("--header", required=True, type=Path)
    parser.add_argument("--fixture", type=Path)
    args = parser.parse_args()
    source = args.source.resolve()
    if (source / "VERSION").read_text().strip() != "8.2.2":
        parser.error("TCG bootstrap requires QEMU 8.2.2")
    loaded = {}
    for name, expected in sorted(PINS.items(), key=lambda item: item[0] != "target/i386/cpu.c"):
        raw = (source / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            parser.error("not pristine pinned QEMU 8.2.2: " + name)
        loaded[name] = raw.decode()
    modified = transformed(loaded)
    modified["target/i386/pouf-hyperv.h"] = args.header.read_text()
    modified["target/i386/tcg/sysemu/pouf-hyperv.c"] = args.implementation.read_text()
    fixture = args.fixture or Path(__file__).with_name("pouf-synic-test.c")
    modified["target/i386/tcg/sysemu/pouf-synic-test.c"] = fixture.read_text()
    for name in ("target/i386/pouf-hyperv.h", "target/i386/tcg/sysemu/pouf-hyperv.c",
                 "target/i386/tcg/sysemu/pouf-synic-test.c"):
        if (source / name).exists():
            parser.error("refusing to overwrite " + name)
    # All inputs and anchors are checked before mutating the private tree.
    for name, content in modified.items():
        (source / name).write_text(content)
    print("Staged the experimental TCG CPU bootstrap; software SynIC enabled; native driver acceptance remains pending")


if __name__ == "__main__":
    main()
