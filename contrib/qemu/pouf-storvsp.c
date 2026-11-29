/* SPDX-License-Identifier: GPL-2.0-or-later
 * QEMU 8.2.2 single-LUN StorVSP. Go owns VSTOR/SCSI; QEMU owns DMA and disk I/O.
 * Experimental: native x86 KVM guest acceptance remains required.
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "qemu/error-report.h"
#include "qemu/rcu.h"
#include "hw/hyperv/vmbus.h"
#include "hw/hyperv/hyperv.h"
#include "hw/qdev-properties.h"
#include "hw/qdev-properties-system.h"
#include "exec/memory.h"
#include "sysemu/dma.h"
#include "sysemu/block-backend.h"
#include "qapi/error.h"
#include "migration/blocker.h"
#include "sysemu/kvm.h"
#include "sysemu/runstate.h"
#include "libpouf_vmbus.h"

#define TYPE_POUF_STOR "pouf-hv-scsi"
#define STOR_PACKET 64
#define STOR_MAX_TRANSFER (128 * 1024)
#define STOR_MAX_SG 33
OBJECT_DECLARE_SIMPLE_TYPE(PoufStor, POUF_STOR)

struct PoufStor {
    VMBusDevice parent_obj;
    BlockBackend *blk;
    char *serial;
    int64_t capacity;
    bool readonly;
    QEMUTimer *timer;
    uint64_t handle;
    bool failed, busy;
    Error *migration_blocker;
};

static VMBusChannel *stor_channel(PoufStor *s)
{
    return vmbus_device_channel(&s->parent_obj, 0);
}

static int stor_info(void *opaque, int64_t *capacity, uint32_t *readonly)
{
    PoufStor *s = opaque;
    *capacity = s->capacity;
    *readonly = s->readonly;
    return 0;
}

static int stor_read(void *opaque, int64_t offset, uint8_t *data, size_t size)
{
    PoufStor *s = opaque;
    if (offset < 0 || offset > s->capacity ||
        size > STOR_MAX_TRANSFER || size > s->capacity - offset) {
        return -EINVAL;
    }
    return blk_pread(s->blk, offset, size, data, 0);
}

static int stor_write(void *opaque, int64_t offset,
                      const uint8_t *data, size_t size)
{
    PoufStor *s = opaque;
    if (s->readonly || offset < 0 || offset > s->capacity ||
        size > STOR_MAX_TRANSFER || size > s->capacity - offset) {
        return -EINVAL;
    }
    return blk_pwrite(s->blk, offset, size, data, 0);
}

static int stor_flush(void *opaque)
{
    PoufStor *s = opaque;
    return blk_flush(s->blk);
}

/* Validate the ENTIRE request before any disk side effect. Never dispatch DMA
 * to MMIO, ROM, RAM devices, or overlapping guest ranges. The BQL protects this
 * mapping for the synchronous call; there is no iothread or hotplug support.
 */
static bool stor_validate_dma(VMBusChanReq *req)
{
    QEMUSGList *sgl = &req->sgl;
    uint64_t total = 0;
    unsigned translations = 0;
    int i, j;
    bool valid = false;

    if (sgl->size > STOR_MAX_TRANSFER || sgl->nsg < 0 ||
        sgl->nsg > STOR_MAX_SG) {
        return false;
    }
    rcu_read_lock();
    for (i = 0; i < sgl->nsg; i++) {
        hwaddr addr = sgl->sg[i].base, left = sgl->sg[i].len;
        if (!left || left > STOR_MAX_TRANSFER - total ||
            addr > UINT64_MAX - left) {
            goto out;
        }
        total += left;
        for (j = 0; j < i; j++) {
            if (addr < sgl->sg[j].base + sgl->sg[j].len &&
                sgl->sg[j].base < addr + left) {
                goto out;
            }
        }
        while (left) {
            hwaddr xlat, len = left;
            MemoryRegion *mr;
            if (++translations > 128) {
                goto out;
            }
            mr = address_space_translate(sgl->as, addr, &xlat, &len,
                                         true, MEMTXATTRS_UNSPECIFIED);
            if (!len || !memory_region_is_ram(mr) ||
                memory_region_is_rom(mr) || memory_region_is_romd(mr) ||
                memory_region_is_ram_device(mr) || mr->readonly) {
                goto out;
            }
            addr += len;
            left -= len;
        }
    }
    valid = total == sgl->size;
out:
    rcu_read_unlock();
    return valid;
}

static int stor_dma(void *opaque, uint64_t offset, uint8_t *data,
                    size_t size, bool write)
{
    VMBusChanReq *req = opaque;
    QEMUSGList *sgl = &req->sgl;
    size_t done = 0;
    int i;
    if (offset > sgl->size || size > sgl->size - offset ||
        !stor_validate_dma(req)) {
        return -EINVAL;
    }
    for (i = 0; i < sgl->nsg && done < size; i++) {
        size_t n;
        MemTxResult ret;
        if (offset >= sgl->sg[i].len) {
            offset -= sgl->sg[i].len;
            continue;
        }
        n = MIN(size - done, sgl->sg[i].len - offset);
        if (write) {
            ret = dma_memory_write(sgl->as, sgl->sg[i].base + offset,
                                   data + done, n, MEMTXATTRS_UNSPECIFIED);
        } else {
            ret = dma_memory_read(sgl->as, sgl->sg[i].base + offset,
                                  data + done, n, MEMTXATTRS_UNSPECIFIED);
        }
        if (ret != MEMTX_OK) {
            return -EFAULT;
        }
        done += n;
        offset = 0;
    }
    return done == size ? 0 : -EFAULT;
}

static int stor_dma_read(void *opaque, uint64_t offset,
                         uint8_t *data, size_t size)
{
    return stor_dma(opaque, offset, data, size, false);
}
static int stor_dma_write(void *opaque, uint64_t offset,
                          const uint8_t *data, size_t size)
{
    return stor_dma(opaque, offset, (uint8_t *)data, size, true);
}
static const PoufStorOps stor_ops = {
    .abi_version = POUF_STOR_ABI_VERSION,
    .struct_size = sizeof(PoufStorOps),
    .info = stor_info,
    .read = stor_read,
    .write = stor_write,
    .flush = stor_flush,
    .dma_read = stor_dma_read,
    .dma_write = stor_dma_write,
};

static void stor_fail(PoufStor *s, const char *error)
{
    s->failed = true;
    timer_del(s->timer);
    error_report("Pouf StorVSP: %s", error);
    vm_stop(RUN_STATE_INTERNAL_ERROR);
}

static void stor_tick(void *opaque)
{
    PoufStor *s = opaque;
    VMBusChannel *chan = stor_channel(s);
    char error[256];
    unsigned work;
    if (s->busy || s->failed || !s->handle || !vmbus_channel_is_open(chan)) {
        return;
    }
    s->busy = true;
    for (work = 0; work < 16; work++) {
        VMBusChanReq *req;
        uint8_t response[STOR_PACKET];
        int ret;
        if (vmbus_channel_recv_start(chan) < 0) {
            stor_fail(s, "receive start failed");
            break;
        }
        req = vmbus_channel_recv_peek(chan, sizeof(*req));
        if (!req) {
            if (vmbus_channel_recv_done(chan) < 0) {
                stor_fail(s, "receive completion failed");
            }
            break;
        }
        if (req->msglen != STOR_PACKET || !req->need_comp ||
            (req->pkt_type != VMBUS_PACKET_DATA_INBAND &&
             req->pkt_type != VMBUS_PACKET_DATA_USING_GPA_DIRECT) ||
            !stor_validate_dma(req)) {
            vmbus_free_req(req);
            stor_fail(s, "invalid storage packet or DMA");
            break;
        }
        /* Critical ordering: a full ring leaves the request unconsumed and
         * does not execute a disk write/flush. A send failure after execution
         * is fatal, never retried. QEMU owns the reservation and completion.
         */
        ret = vmbus_channel_reserve(chan, 0, STOR_PACKET);
        if (ret == -ENOSPC || ret == -EAGAIN) {
            vmbus_free_req(req);
            if (vmbus_channel_recv_done(chan) < 0) {
                stor_fail(s, "receive completion failed");
            }
            break;
        }
        if (ret < 0) {
            vmbus_free_req(req);
            stor_fail(s, "completion reservation failed");
            break;
        }
        ret = PoufStorProcess(s->handle, req, req->msg, req->msglen,
                               req->sgl.size, response, sizeof(response),
                               error, sizeof(error));
        if (ret < 0) {
            vmbus_free_req(req);
            stor_fail(s, error);
            break;
        }
        /* recv_pop depends on QEMU's current receive cursor, so do it after
         * the synchronous operation and before starting another receive.
         */
        vmbus_channel_recv_pop(chan);
        ret = vmbus_channel_send_completion(req, response, sizeof(response));
        vmbus_free_req(req);
        if (ret < 0 || vmbus_channel_recv_done(chan) < 0) {
            stor_fail(s, "completion publication failed; request not retried");
            break;
        }
    }
    s->busy = false;
    if (!s->failed && vmbus_channel_is_open(chan)) {
        timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10 * SCALE_MS);
    }
}

static void stor_notify(VMBusChannel *chan)
{
    PoufStor *s = POUF_STOR(vmbus_channel_device(chan));
    if (!s->failed && !s->busy) {
        timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    }
}
static void stor_reset(VMBusDevice *vdev)
{
    PoufStor *s = POUF_STOR(vdev);
    char error[256];
    if (s->timer) {
        timer_del(s->timer);
    }
    if (s->busy) {
        stor_fail(s, "reset during synchronous storage I/O");
        return;
    }
    if (s->handle && PoufStorReset(s->handle, error, sizeof(error)) < 0) {
        stor_fail(s, error);
        return;
    }
    s->failed = false;
}
static int stor_open(VMBusChannel *chan)
{
    PoufStor *s = POUF_STOR(vmbus_channel_device(chan));
    stor_reset(&s->parent_obj);
    if (s->failed) {
        return -EIO;
    }
    timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10 * SCALE_MS);
    return 0;
}
static void stor_close(VMBusChannel *chan)
{
    stor_reset(vmbus_channel_device(chan));
}
static void stor_realize(VMBusDevice *vdev, Error **errp)
{
    PoufStor *s = POUF_STOR(vdev);
    uint64_t perm = BLK_PERM_CONSISTENT_READ;
    char error[256];
    if (!kvm_enabled() || !hyperv_is_synic_enabled()) {
        error_setg(errp, "Pouf StorVSP requires x86 KVM and Hyper-V SynIC");
        return;
    }
    if (!s->blk || !blk_is_available(s->blk)) {
        error_setg(errp, "Pouf StorVSP requires a disposable drive backend");
        return;
    }
    if (blk_supports_write_perm(s->blk)) {
        perm |= BLK_PERM_WRITE;
    }
    /* Do not share write/resize permissions: capacity and identity are fixed.
     * In particular this controller must not race another device's writes.
     */
    if (blk_set_perm(s->blk, perm, BLK_PERM_CONSISTENT_READ, errp) < 0) {
        return;
    }
    s->capacity = blk_getlength(s->blk);
    s->readonly = !blk_is_writable(s->blk);
    if (!s->serial) {
        s->serial = g_strdup("pouf-storvsp-01");
    }
    s->handle = PoufStorCreate((PoufStorOps *)&stor_ops, s, s->serial,
                                strlen(s->serial), error, sizeof(error));
    if (!s->handle) {
        error_setg(errp, "create Go storage controller: %s", error);
        return;
    }
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, stor_tick, s);
    error_setg(&s->migration_blocker, "Pouf StorVSP state is not migratable");
    if (migrate_add_blocker(&s->migration_blocker, errp) < 0) {
        PoufStorClose(s->handle);
        s->handle = 0;
        timer_free(s->timer);
        s->timer = NULL;
    }
}
static void stor_unrealize(VMBusDevice *vdev)
{
    PoufStor *s = POUF_STOR(vdev);
    assert(!s->busy);
    if (s->timer) {
        timer_del(s->timer);
        timer_free(s->timer);
        s->timer = NULL;
    }
    if (s->handle) {
        PoufStorClose(s->handle);
        s->handle = 0;
    }
    if (s->migration_blocker) {
        migrate_del_blocker(&s->migration_blocker);
    }
}
static char *stor_state(Object *obj, Error **errp)
{
    PoufStor *s = POUF_STOR(obj);
    char state[4096], error[256];
    /* Synchronous disk I/O can poll QEMU's AioContext. Avoid Go reentry. */
    if (s->busy || !s->handle ||
        PoufStorSnapshot(s->handle, state, sizeof(state),
                          error, sizeof(error)) < 0) {
        error_setg(errp, "Go storage state unavailable");
        return NULL;
    }
    return g_strdup(state);
}
static Property stor_properties[] = {
    DEFINE_PROP_DRIVE("drive", PoufStor, blk),
    DEFINE_PROP_STRING("serial", PoufStor, serial),
    DEFINE_PROP_END_OF_LIST(),
};
static void stor_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VMBusDeviceClass *vdc = VMBUS_DEVICE_CLASS(klass);
    qemu_uuid_parse("ba6163d9-04a1-4d29-b605-72e2ffb1dc7f", &vdc->classid);
    qemu_uuid_parse("83f8638b-8dca-4e4c-a7cb-4e0b05d56c83", &vdc->instanceid);
    vdc->channel_flags = VMBUS_CHANNEL_SERVER_SUPPORTS_GPADLS;
    vdc->vmdev_realize = stor_realize;
    vdc->vmdev_unrealize = stor_unrealize;
    vdc->vmdev_reset = stor_reset;
    vdc->open_channel = stor_open;
    vdc->close_channel = stor_close;
    vdc->chan_notify_cb = stor_notify;
    dc->desc = "Pouf single-LUN Hyper-V SCSI controller with Go VSTOR service";
    dc->hotpluggable = false;
    dc->user_creatable = true;
    device_class_set_props(dc, stor_properties);
    object_class_property_add_str(klass, "storage-state", stor_state, NULL);
}
static const TypeInfo stor_type = {
    .name = TYPE_POUF_STOR,
    .parent = TYPE_VMBUS_DEVICE,
    .instance_size = sizeof(PoufStor),
    .class_init = stor_class_init,
};
static void stor_register_types(void)
{
    type_register_static(&stor_type);
}
type_init(stor_register_types)
