/* SPDX-License-Identifier: GPL-2.0-or-later
 * Explicit test fixture for the software SynIC. Not a production VMBus offer.
 * Commands at ISA port 0x3000 configure one message/event loopback connection.
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/main-loop.h"
#include "hw/isa/isa.h"
#include "hw/hyperv/hyperv.h"
#include "pouf-hyperv.h"
#include "migration/vmstate.h"
#include "qapi/error.h"

#define TYPE_POUF_SYNIC_TEST "pouf-hv-synic-test"
OBJECT_DECLARE_SIMPLE_TYPE(PoufSynicTest, POUF_SYNIC_TEST)

struct PoufSynicTest {
    ISADevice parent_obj;
    MemoryRegion io;
    HvSintRoute *message_route, *event_route;
    EventNotifier event;
    struct hyperv_message message;
    uint32_t completions, events;
    int status, message_status, event_status;
    bool inflight, registered, resetting, event_ready;
};

static void fixture_release(PoufSynicTest *s)
{
    if (s->event_ready) {
        event_notifier_set_handler(&s->event, NULL);
        event_notifier_cleanup(&s->event);
        s->event_ready = false;
    }
    hyperv_sint_route_unref(s->message_route);
    hyperv_sint_route_unref(s->event_route);
    s->message_route = s->event_route = NULL;
    s->resetting = false;
}

static void fixture_stop(PoufSynicTest *s)
{
    if (s->registered) {
        pouf_hv_set_msg_handler(8, NULL, NULL);
        hyperv_set_event_flag_handler(7, NULL);
        s->registered = false;
    }
    s->resetting = true;
    if (!s->inflight) {
        fixture_release(s);
    }
}

static void fixture_complete(void *opaque, int status)
{
    PoufSynicTest *s = opaque;
    s->inflight = false;
    if (s->resetting) {
        fixture_release(s);
    } else {
        s->message_status = status;
        s->completions++;
    }
    object_unref(OBJECT(s));
}

static uint16_t fixture_message(const struct hyperv_post_message_input *msg, void *opaque)
{
    PoufSynicTest *s = opaque;
    int ret;
    if (msg->payload_size > sizeof(s->message.payload)) {
        return HV_STATUS_INVALID_HYPERCALL_INPUT;
    }
    if (s->inflight || s->resetting) {
        return HV_STATUS_INSUFFICIENT_BUFFERS;
    }
    memset(&s->message, 0, sizeof(s->message));
    s->message.header.message_type = msg->message_type;
    s->message.header.payload_size = msg->payload_size;
    memcpy(s->message.payload, msg->payload, msg->payload_size);
    s->inflight = true;
    object_ref(OBJECT(s)); /* callback data survives a reset/unrealize */
    ret = hyperv_post_msg(s->message_route, &s->message);
    if (ret < 0) {
        s->inflight = false;
        object_unref(OBJECT(s));
        return HV_STATUS_INSUFFICIENT_BUFFERS;
    }
    return HV_STATUS_SUCCESS;
}

static void fixture_event(EventNotifier *event)
{
    PoufSynicTest *s = container_of(event, PoufSynicTest, event);
    event_notifier_test_and_clear(event);
    if (!s->resetting) {
        s->event_status = hyperv_set_event_flag(s->event_route, 7);
        s->events++;
    }
}

static int fixture_start(PoufSynicTest *s)
{
    CPUState *cpu = qemu_get_cpu(0);
    if (s->registered || s->resetting || s->inflight ||
        !cpu || !pouf_hv_enabled(&X86_CPU(cpu)->env)) {
        return -EINVAL;
    }
    s->message_route = hyperv_sint_route_new(0, 2, fixture_complete, s);
    s->event_route = hyperv_sint_route_new(0, 2, NULL, NULL);
    if (!s->message_route || !s->event_route) {
        fixture_release(s);
        return -EINVAL;
    }
    if (event_notifier_init(&s->event, false) < 0) {
        fixture_release(s);
        return -EIO;
    }
    s->event_ready = true;
    event_notifier_set_handler(&s->event, fixture_event);
    if (pouf_hv_set_msg_handler(8, fixture_message, s) < 0) {
        fixture_release(s);
        return -EEXIST;
    }
    if (hyperv_set_event_flag_handler(7, &s->event) < 0) {
        pouf_hv_set_msg_handler(8, NULL, NULL);
        fixture_release(s);
        return -EEXIST;
    }
    s->registered = true;
    return 0;
}

static uint64_t fixture_read(void *opaque, hwaddr addr, unsigned size)
{
    PoufSynicTest *s = opaque;
    switch (addr) {
    case 0: return (uint32_t)s->status;
    case 4: return s->completions;
    case 8: return s->events;
    case 12: return s->inflight;
    case 16: return (uint32_t)s->message_status;
    case 20: return (uint32_t)s->event_status;
    default: return 0;
    }
}

static void fixture_write(void *opaque, hwaddr addr, uint64_t value, unsigned size)
{
    PoufSynicTest *s = opaque;
    if (addr != 0) {
        return;
    }
    if (value == 1) {
        s->status = fixture_start(s);
    } else if (value == 2) {
        s->status = s->event_route ?
                    hyperv_set_event_flag(s->event_route, HV_EVENT_FLAGS_COUNT) : -EINVAL;
    } else if (value == 4) {
        if (s->inflight) {
            s->status = -EBUSY;
        } else {
            fixture_stop(s);
            s->status = 0;
        }
    } else {
        s->status = -EINVAL;
    }
}

static const MemoryRegionOps fixture_ops = {
    .read = fixture_read, .write = fixture_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 4, .valid.max_access_size = 4,
    .impl.min_access_size = 4, .impl.max_access_size = 4,
};

static void fixture_reset(DeviceState *dev)
{
    PoufSynicTest *s = POUF_SYNIC_TEST(dev);
    fixture_stop(s);
    s->completions = s->events = 0;
    s->status = s->message_status = s->event_status = 0;
}

static void fixture_realize(DeviceState *dev, Error **errp)
{
    PoufSynicTest *s = POUF_SYNIC_TEST(dev);
    memory_region_init_io(&s->io, OBJECT(s), &fixture_ops, s,
                          "pouf-synic-test", 32);
    memory_region_add_subregion(isa_address_space_io(ISA_DEVICE(dev)), 0x3000, &s->io);
}

static void fixture_unrealize(DeviceState *dev)
{
    PoufSynicTest *s = POUF_SYNIC_TEST(dev);
    fixture_stop(s);
    memory_region_del_subregion(isa_address_space_io(ISA_DEVICE(dev)), &s->io);
}

static const VMStateDescription fixture_vmstate = {
    .name = TYPE_POUF_SYNIC_TEST, .unmigratable = 1,
};
static void fixture_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    dc->realize = fixture_realize;
    dc->unrealize = fixture_unrealize;
    dc->reset = fixture_reset;
    dc->vmsd = &fixture_vmstate;
    dc->hotpluggable = false;
    dc->desc = "Pouf software SynIC probe fixture (not a VMBus device)";
}
static const TypeInfo fixture_type = {
    .name = TYPE_POUF_SYNIC_TEST,
    .parent = TYPE_ISA_DEVICE,
    .instance_size = sizeof(PoufSynicTest),
    .class_init = fixture_class_init,
};
static void fixture_register(void)
{
    type_register_static(&fixture_type);
}
type_init(fixture_register)
