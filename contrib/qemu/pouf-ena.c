/* SPDX-License-Identifier: BSD-3-Clause
 * Experimental Pouf ENA PCI transport. Not production compatible.
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/main-loop.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "hw/pci/pci.h"
#include "hw/pci/pci_device.h"
#include "hw/pci/msix.h"
#include "hw/qdev-properties.h"
#include "net/net.h"
#include "exec/address-spaces.h"
#include "migration/vmstate.h"
#include "pouf_ena.h"
#include "libpouf_ena.h"

#define TYPE_POUF_ENA "pouf-ena-experimental"
OBJECT_DECLARE_SIMPLE_TYPE(PoufENA, POUF_ENA)

struct PoufENA {
    PCIDevice parent_obj;
    MemoryRegion mmio;
    NICState *nic;
    NICConf conf;
    QEMUBH *send_bh;
    QEMUTimer *keepalive_timer, *io_retry_timer;
    uint8_t *frame;
    size_t frame_len;
    uint64_t handle;
    unsigned test_rejections_remaining;
    char *test_rejected_digest;
    bool test_completion_enabled, test_completion_armed;
    unsigned test_completion_failures;
};

/* Virtual time pauses with the guest. Ticks coalesce in the Go event core
 * while the guest owns no free AENQ slots. */
static void pouf_keepalive_tick(void *opaque)
{
    PoufENA *s = opaque;
    PoufENAKeepAliveTick(s->handle);
    timer_mod(s->keepalive_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1000);
}

/* BQL is held for all callbacks. Validate the entire range before touching
 * RAM, and use the PCI address space so IOMMU translations are honored.
 */
static bool pouf_ena_ram(PoufENA *s, uint64_t addr, size_t size)
{
    AddressSpace *as = pci_get_address_space(&s->parent_obj);
    hwaddr left = size, current = addr;
    unsigned pieces = 0;
    if (!size || size > 65536 || addr > UINT64_MAX - (size - 1)) {
        return false;
    }
    RCU_READ_LOCK_GUARD();
    while (left) {
        hwaddr xlat, len = left;
        MemoryRegion *mr;
        if (++pieces > 64) {
            return false;
        }
        mr = address_space_translate(as, current, &xlat, &len, true,
                                     MEMTXATTRS_UNSPECIFIED);
        if (!len || !memory_region_is_ram(mr) || mr->readonly ||
            memory_region_is_rom(mr) || memory_region_is_romd(mr) ||
            memory_region_is_ram_device(mr)) {
            return false;
        }
        current += len;
        left -= len;
    }
    return true;
}

static int pouf_read(void *opaque, uint64_t addr, void *data, size_t len)
{
    PoufENA *s = opaque;
    if (!pouf_ena_ram(s, addr, len)) {
        return -1;
    }
    return pci_dma_read(&s->parent_obj, addr, data, len) == MEMTX_OK ? 0 : -1;
}

static int pouf_write(void *opaque, uint64_t addr, const void *data, size_t len)
{
    PoufENA *s = opaque;
    if (!pouf_ena_ram(s, addr, len)) {
        return -1;
    }
    if (s->test_completion_armed && len == 1 && s->test_completion_failures) {
        s->test_completion_failures--;
        fprintf(stderr, "ena test rejected completion write\n");
        return -1;
    }
    int result = pci_dma_write(&s->parent_obj, addr, data, len) == MEMTX_OK ? 0 : -1;
    if (s->test_completion_armed && len == 1 && !s->test_completion_failures && !result) {
        s->test_completion_armed = false;
        fprintf(stderr, "ena test completion write recovered\n");
    }
    return result;
}

static void pouf_schedule_io_retry(PoufENA *s, int status)
{
    if ((status == -2 || (status == -3 && !s->frame)) &&
        !timer_pending(s->io_retry_timer)) {
        timer_mod(s->io_retry_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1);
    }
}

static void pouf_io_retry_tick(void *opaque)
{
    PoufENA *s = opaque;
    int status;
    if (getenv("POUF_ENA_TRACE_RETRY")) {
        fprintf(stderr, "ena I/O retry timer fired\n");
    }
    status = PoufENAPumpCompletions(s->handle);
    pouf_schedule_io_retry(s, status);
    /* An RX completion can remain blocked while unrelated TX makes progress. */
    pouf_schedule_io_retry(s, PoufENAPumpTX(s->handle));
    qemu_flush_queued_packets(qemu_get_queue(s->nic));
}

static void pouf_send_bh(void *opaque)
{
    PoufENA *s = opaque;
    uint8_t *frame = s->frame;
    size_t len = s->frame_len;
    s->frame = NULL;
    s->frame_len = 0;
    if (frame) {
        qemu_send_packet(qemu_get_queue(s->nic), frame, len);
        g_free(frame);
        /* Resume work only from current queue state; queue indices may have
         * been destroyed and reused since the frame was accepted. */
        pouf_schedule_io_retry(s, PoufENAPumpTX(s->handle));
    }
}

/* Accept at most one frame until the BH runs. This avoids reentering the Go
 * ABI from a synchronous network callback.
 */
static int pouf_send(void *opaque, const void *data, size_t len)
{
    PoufENA *s = opaque;
    if (s->frame || !len || len > 65535) {
        return -1;
    }
    if (getenv("POUF_TEST_ENA_COMPLETION_RETRY")) {
        static const char marker[] = "POUF_ENA_COMPLETION_TOKEN_V1";
        const uint8_t *frame = data;
        for (size_t i = 0; i + sizeof(marker) - 1 <= len; i++) {
            if (memcmp(frame + i, marker, sizeof(marker) - 1) == 0) {
                fprintf(stderr, "ena test accepted completion frame\n");
                if (s->test_completion_enabled) {
                    s->test_completion_enabled = false;
                    s->test_completion_armed = true;
                    s->test_completion_failures = 3;
                }
                break;
            }
        }
    }
    if (s->test_rejections_remaining) {
        static const char marker[] = "POUF_ENA_RETRY_TOKEN_V1";
        const uint8_t *frame = data;
        for (size_t i = 0; i + sizeof(marker) - 1 <= len; i++) {
            if (memcmp(frame + i, marker, sizeof(marker) - 1) == 0) {
                s->test_rejections_remaining--;
                if (!s->test_rejected_digest) {
                    s->test_rejected_digest = g_compute_checksum_for_data(G_CHECKSUM_SHA256, frame, len);
                }
                if (getenv("POUF_ENA_TRACE_RETRY")) {
                    fprintf(stderr, "ena test rejected matching frame\n");
                }
                return -1;
            }
        }
    }
    if (s->test_rejected_digest) {
        char *digest = g_compute_checksum_for_data(G_CHECKSUM_SHA256, data, len);
        if (g_str_equal(digest, s->test_rejected_digest)) {
            if (getenv("POUF_ENA_TRACE_RETRY")) {
                fprintf(stderr, "ena test rejected frame accepted unchanged\n");
            }
            g_clear_pointer(&s->test_rejected_digest, g_free);
        }
        g_free(digest);
    }
    s->frame = g_memdup2(data, len);
    s->frame_len = len;
    qemu_bh_schedule(s->send_bh);
    return 0;
}

static void pouf_irq(void *opaque, uint16_t vector)
{
    PoufENA *s = opaque;
    if (vector < 9) {
        msix_notify(&s->parent_obj, vector);
    }
}

static uint64_t pouf_mmio_read(void *opaque, hwaddr addr, unsigned size)
{
    PoufENA *s = opaque;
    uint32_t result = UINT32_MAX;
    if (size == 4 && addr <= UINT32_MAX) {
        PoufENARead32(s->handle, addr, &result);
    }
    return result;
}

static void pouf_mmio_write(void *opaque, hwaddr addr, uint64_t value,
                             unsigned size)
{
    PoufENA *s = opaque;
    if (size == 4 && addr <= UINT32_MAX) {
        int status;
        if (addr == 0x54 && (value & 1)) {
            qemu_bh_cancel(s->send_bh);
            timer_del(s->io_retry_timer);
            s->test_completion_armed = false;
            g_clear_pointer(&s->test_rejected_digest, g_free);
            g_clear_pointer(&s->frame, g_free);
            s->frame_len = 0;
        }
        status = PoufENAWrite32(s->handle, addr, value);
        pouf_schedule_io_retry(s, status);
        /* An RX refill doorbell on any implemented queue ID can release
         * frames QEMU queued while no buffer was posted. */
        if (addr == 0x2c || PoufENADoorbellQueue(addr) >= 0) {
            qemu_flush_queued_packets(qemu_get_queue(s->nic));
        }
    }
}

static const MemoryRegionOps pouf_mmio_ops = {
    .read = pouf_mmio_read,
    .write = pouf_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4, .unaligned = false },
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};

static ssize_t pouf_receive(NetClientState *nc, const uint8_t *data, size_t len)
{
    PoufENA *s = qemu_get_nic_opaque(nc);
    int accepted = 0;
    uint16_t id = 0;
    int status;
    status = PoufENAReceiveAuto(s->handle, (void *)data, len, &id, &accepted);
    if (accepted) {
        if (status != 0) pouf_schedule_io_retry(s, -2);
        return len;
    }
    return 0;
}

static void pouf_link_changed(NetClientState *nc)
{
    PoufENA *s = qemu_get_nic_opaque(nc);
    PoufENASetLink(s->handle, !nc->link_down);
}

static NetClientInfo pouf_net_info = {
    .type = NET_CLIENT_DRIVER_NIC,
    .size = sizeof(NICState),
    .receive = pouf_receive,
    .link_status_changed = pouf_link_changed,
};

static void pouf_reset(DeviceState *dev)
{
    PoufENA *s = POUF_ENA(dev);
    qemu_bh_cancel(s->send_bh);
    timer_del(s->io_retry_timer);
    s->test_completion_armed = false;
    g_clear_pointer(&s->test_rejected_digest, g_free);
    g_clear_pointer(&s->frame, g_free);
    s->frame_len = 0;
    if (s->handle) {
        PoufENAReset(s->handle);
    }
    if (s->keepalive_timer) {
        timer_del(s->keepalive_timer);
        timer_mod(s->keepalive_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1000);
    }
}

static void pouf_realize(PCIDevice *dev, Error **errp)
{
    PoufENA *s = POUF_ENA(dev);
    PoufENACallbacks cb = { s, pouf_read, pouf_write, pouf_send, pouf_irq };
    qemu_macaddr_default_if_unset(&s->conf.macaddr);
    s->send_bh = qemu_bh_new(pouf_send_bh, s);
    s->io_retry_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, pouf_io_retry_tick, s);
    s->test_rejections_remaining =
        g_strcmp0(getenv("POUF_TEST_ENA_TX_RETRY"), "1") == 0 ? 3 : 0;
    s->test_completion_enabled =
        g_strcmp0(getenv("POUF_TEST_ENA_COMPLETION_RETRY"), "1") == 0;
    s->handle = PoufENACreate(&cb, s->conf.macaddr.a, 9);
    if (!s->handle) {
        error_setg(errp, "could not create Pouf ENA core");
        timer_free(s->io_retry_timer);
        qemu_bh_delete(s->send_bh);
        s->send_bh = NULL;
        return;
    }
    memory_region_init_io(&s->mmio, OBJECT(s), &pouf_mmio_ops, s,
                          TYPE_POUF_ENA, 0x4000);
    pci_register_bar(dev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->mmio);
    if (msix_init_exclusive_bar(dev, 9, 1, errp) < 0) {
        PoufENADestroy(s->handle);
        s->handle = 0;
        timer_free(s->io_retry_timer);
        qemu_bh_delete(s->send_bh);
        s->send_bh = NULL;
        return;
    }
    for (unsigned vector = 0; vector < 9; vector++) {
        msix_vector_use(dev, vector);
    }
    s->keepalive_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, pouf_keepalive_tick, s);
    timer_mod(s->keepalive_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1000);
    s->nic = qemu_new_nic(&pouf_net_info, &s->conf, TYPE_POUF_ENA,
                          dev->qdev.id, &dev->qdev.mem_reentrancy_guard, s);
    pouf_link_changed(qemu_get_queue(s->nic));
    qemu_format_nic_info_str(qemu_get_queue(s->nic), s->conf.macaddr.a);
}

static void pouf_exit(PCIDevice *dev)
{
    PoufENA *s = POUF_ENA(dev);
    timer_free(s->keepalive_timer);
    timer_del(s->io_retry_timer);
    timer_free(s->io_retry_timer);
    g_clear_pointer(&s->test_rejected_digest, g_free);
    qemu_del_nic(s->nic);
    qemu_bh_delete(s->send_bh);
    g_free(s->frame);
    PoufENADestroy(s->handle);
    for (unsigned vector = 0; vector < 9; vector++) {
        msix_vector_unuse(dev, vector);
    }
    msix_uninit_exclusive_bar(dev);
}

static Property pouf_properties[] = {
    DEFINE_NIC_PROPERTIES(PoufENA, conf),
    DEFINE_PROP_END_OF_LIST(),
};

static const VMStateDescription pouf_vmstate = {
    .name = TYPE_POUF_ENA,
    .unmigratable = 1,
};

static void pouf_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *pc = PCI_DEVICE_CLASS(klass);
    pc->realize = pouf_realize;
    pc->exit = pouf_exit;
    pc->vendor_id = 0x1d0f;
    pc->device_id = 0xec20;
    pc->class_id = PCI_CLASS_NETWORK_ETHERNET;
    dc->reset = pouf_reset;
    dc->vmsd = &pouf_vmstate;
    device_class_set_props(dc, pouf_properties);
    dc->hotpluggable = false;
}

static const TypeInfo pouf_info = {
    .name = TYPE_POUF_ENA,
    .parent = TYPE_PCI_DEVICE,
    .instance_size = sizeof(PoufENA),
    .class_init = pouf_class_init,
    .interfaces = (const InterfaceInfo[]) {
        { INTERFACE_CONVENTIONAL_PCI_DEVICE },
        { }
    },
};
static void pouf_register(void) { type_register_static(&pouf_info); }
type_init(pouf_register)
