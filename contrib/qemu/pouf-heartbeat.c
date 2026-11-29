/* SPDX-License-Identifier: GPL-2.0-or-later
 * Optional QEMU 8.2.2 VMBus heartbeat device. Transport is QEMU; IC logic is Go.
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "qemu/error-report.h"
#include "hw/hyperv/vmbus.h"
#include "hw/hyperv/hyperv.h"
#include "qapi/error.h"
#include "migration/blocker.h"
#include "sysemu/kvm.h"
#include "sysemu/runstate.h"
#include "libpouf_vmbus.h"

#define TYPE_POUF_HEARTBEAT "pouf-hv-heartbeat"
OBJECT_DECLARE_SIMPLE_TYPE(PoufHeartbeat, POUF_HEARTBEAT)

struct PoufHeartbeat {
    VMBusDevice parent_obj;
    QEMUTimer *timer;
    uint64_t handle;
    uint64_t generation;
    bool failed;
    Error *migration_blocker;
};

static VMBusChannel *pouf_channel(PoufHeartbeat *s)
{
    return vmbus_device_channel(&s->parent_obj, 0);
}

static int native_info(void *opaque, uint64_t *generation, uint32_t *open)
{
    PoufHeartbeat *s = opaque;
    *generation = s->generation;
    *open = vmbus_channel_is_open(pouf_channel(s));
    return POUF_IO_OK;
}

static int native_send(void *opaque, uint16_t type, uint16_t flags,
                       uint64_t transaction, const uint8_t *data, size_t size)
{
    PoufHeartbeat *s = opaque;
    VMBusChannel *chan = pouf_channel(s);
    ssize_t ret;
    if (!vmbus_channel_is_open(chan)) {
        return POUF_IO_CLOSED;
    }
    if (type != VMBUS_PACKET_DATA_INBAND || flags || size > 72) {
        return -EPROTO;
    }
    ret = vmbus_channel_reserve(chan, 0, size);
    if (ret == -EAGAIN || ret == -ENOSPC) {
        return POUF_IO_AGAIN;
    }
    if (ret < 0) {
        return ret;
    }
    /* QEMU copies the borrowed Go buffer before this callback returns. */
    ret = vmbus_channel_send(chan, type, NULL, 0, (void *)data, size,
                            false, transaction);
    return ret < 0 ? ret : POUF_IO_OK;
}

static int native_receive(void *opaque, uint16_t *type, uint16_t *flags,
                          uint64_t *transaction, uint8_t *data,
                          size_t capacity, size_t *size)
{
    PoufHeartbeat *s = opaque;
    VMBusChannel *chan = pouf_channel(s);
    VMBusChanReq *req;
    int ret;
    ssize_t done;
    if (!vmbus_channel_is_open(chan)) {
        return POUF_IO_CLOSED;
    }
    ret = vmbus_channel_recv_start(chan);
    if (ret < 0) {
        return ret;
    }
    req = vmbus_channel_recv_peek(chan, sizeof(*req));
    if (!req) {
        done = vmbus_channel_recv_done(chan);
        return done < 0 ? done : POUF_IO_AGAIN;
    }
    if (req->pkt_type != VMBUS_PACKET_DATA_INBAND || req->need_comp ||
        req->sgl.nsg || req->msglen > capacity) {
        vmbus_free_req(req);
        vmbus_channel_recv_done(chan);
        return -EPROTO;
    }
    *type = req->pkt_type;
    *flags = 0;
    *transaction = req->transaction_id;
    *size = req->msglen;
    memcpy(data, req->msg, req->msglen);
    vmbus_channel_recv_pop(chan);
    vmbus_free_req(req);
    done = vmbus_channel_recv_done(chan);
    return done < 0 ? done : POUF_IO_OK;
}

static const PoufVMBusOps native_ops = {
    .abi_version = POUF_VMBUS_ABI_VERSION,
    .struct_size = sizeof(PoufVMBusOps),
    .info = native_info,
    .send = native_send,
    .receive = native_receive,
};

static void pouf_fail(PoufHeartbeat *s, const char *error)
{
    s->failed = true;
    timer_del(s->timer);
    error_report("Pouf VMBus heartbeat: %s", error);
    vm_stop(RUN_STATE_INTERNAL_ERROR);
}

static void pouf_tick(void *opaque)
{
    PoufHeartbeat *s = opaque;
    char error[256];
    if (s->failed || !s->handle || !vmbus_channel_is_open(pouf_channel(s))) {
        return;
    }
    if (PoufHeartbeatTick(s->handle, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
                           error, sizeof(error)) < 0) {
        pouf_fail(s, error);
        return;
    }
    timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10 * SCALE_MS);
}

static void pouf_notify(VMBusChannel *chan)
{
    PoufHeartbeat *s = POUF_HEARTBEAT(vmbus_channel_device(chan));
    /* Timer dispatch keeps channel-control completion ahead of service work. */
    if (!s->failed) {
        timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    }
}

static int pouf_open(VMBusChannel *chan)
{
    PoufHeartbeat *s = POUF_HEARTBEAT(vmbus_channel_device(chan));
    char error[256];
    if (s->generation == UINT64_MAX) {
        return -EOVERFLOW;
    }
    if (PoufHeartbeatReset(s->handle, error, sizeof(error)) < 0) {
        pouf_fail(s, error);
        return -EIO;
    }
    s->generation++;
    s->failed = false;
    timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10 * SCALE_MS);
    return 0;
}

static void pouf_reset(VMBusDevice *vdev)
{
    PoufHeartbeat *s = POUF_HEARTBEAT(vdev);
    char error[256];
    if (s->timer) {
        timer_del(s->timer);
    }
    if (s->handle && PoufHeartbeatReset(s->handle, error, sizeof(error)) < 0) {
        pouf_fail(s, error);
        return;
    }
    s->failed = false;
}

static void pouf_close(VMBusChannel *chan)
{
    pouf_reset(vmbus_channel_device(chan));
}

static void pouf_realize(VMBusDevice *vdev, Error **errp)
{
    PoufHeartbeat *s = POUF_HEARTBEAT(vdev);
    char error[256];
    if (!kvm_enabled() || !hyperv_is_synic_enabled()) {
        error_setg(errp, "Pouf heartbeat requires x86 KVM and Hyper-V SynIC");
        return;
    }
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, pouf_tick, s);
    s->handle = PoufHeartbeatCreate((PoufVMBusOps *)&native_ops, s,
                                     error, sizeof(error));
    if (!s->handle) {
        timer_free(s->timer);
        s->timer = NULL;
        error_setg(errp, "create Go heartbeat service: %s", error);
        return;
    }
    error_setg(&s->migration_blocker, "Pouf Go heartbeat state is not migratable");
    if (migrate_add_blocker(&s->migration_blocker, errp) < 0) {
        PoufHeartbeatClose(s->handle);
        s->handle = 0;
        timer_free(s->timer);
        s->timer = NULL;
    }
}

static void pouf_unrealize(VMBusDevice *vdev)
{
    PoufHeartbeat *s = POUF_HEARTBEAT(vdev);
    if (s->timer) {
        timer_del(s->timer);
        timer_free(s->timer);
        s->timer = NULL;
    }
    if (s->handle) {
        PoufHeartbeatClose(s->handle);
        s->handle = 0;
    }
    if (s->migration_blocker) {
        migrate_del_blocker(&s->migration_blocker);
    }
}

static char *pouf_state(Object *obj, Error **errp)
{
    PoufHeartbeat *s = POUF_HEARTBEAT(obj);
    char state[4096], error[256];
    if (!s->handle || PoufHeartbeatSnapshot(s->handle, state, sizeof(state),
                                            error, sizeof(error)) < 0) {
        error_setg(errp, "Go heartbeat state unavailable");
        return NULL;
    }
    return g_strdup(state);
}

static void pouf_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VMBusDeviceClass *vdc = VMBUS_DEVICE_CLASS(klass);
    qemu_uuid_parse("57164f39-9115-4e78-ab55-382f3bd5422d", &vdc->classid);
    qemu_uuid_parse("6f49a9ad-d928-4a19-9d99-7dd7786918ac", &vdc->instanceid);
    vdc->channel_flags = VMBUS_CHANNEL_SERVER_SUPPORTS_GPADLS;
    vdc->vmdev_realize = pouf_realize;
    vdc->vmdev_unrealize = pouf_unrealize;
    vdc->vmdev_reset = pouf_reset;
    vdc->open_channel = pouf_open;
    vdc->close_channel = pouf_close;
    vdc->chan_notify_cb = pouf_notify;
    dc->desc = "Pouf Hyper-V heartbeat with Go IC service";
    dc->hotpluggable = false;
    dc->user_creatable = true;
    object_class_property_add_str(klass, "heartbeat-state", pouf_state, NULL);
}

static const TypeInfo pouf_type = {
    .name = TYPE_POUF_HEARTBEAT,
    .parent = TYPE_VMBUS_DEVICE,
    .instance_size = sizeof(PoufHeartbeat),
    .class_init = pouf_class_init,
};

static void pouf_register_types(void)
{
    type_register_static(&pouf_type);
}
type_init(pouf_register_types)
