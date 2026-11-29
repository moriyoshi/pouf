/* SPDX-License-Identifier: BSD-3-Clause
 * Experimental Pouf gVNIC PCI transport. Not production compatible.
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

#define TYPE_POUF_GVE "pouf-gve-experimental"
OBJECT_DECLARE_SIMPLE_TYPE(PoufGVE, POUF_GVE)

struct PoufGVE {
    PCIDevice parent_obj;
    MemoryRegion registers, doorbells;
    NICState *nic;
    NICConf conf;
    QEMUBH *send_bh;
    QEMUTimer *stats_timer, *tx_retry_timer;
    uint64_t stats_interval;
    uint8_t *frame;
    size_t frame_len;
    uint64_t handle;
    uint32_t queue_pairs;
    unsigned test_rejections_remaining;
};

/* Validate all DMA translations as normal writable RAM before accessing them. */
static bool pouf_gve_ram(PoufGVE *s, uint64_t addr, size_t size)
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
        if (++pieces > 64) return false;
        mr = address_space_translate(as, current, &xlat, &len, true,
                                     MEMTXATTRS_UNSPECIFIED);
        if (!len || !memory_region_is_ram(mr) || mr->readonly ||
            memory_region_is_rom(mr) || memory_region_is_romd(mr) ||
            memory_region_is_ram_device(mr)) return false;
        current += len;
        left -= len;
    }
    return true;
}

static int pouf_gve_read(void *opaque, uint64_t addr, void *data, size_t len)
{
    PoufGVE *s = opaque;
    if (!pouf_gve_ram(s, addr, len)) return -1;
    return pci_dma_read(&s->parent_obj, addr, data, len) == MEMTX_OK ? 0 : -1;
}

static int pouf_gve_write(void *opaque, uint64_t addr, const void *data, size_t len)
{
    PoufGVE *s = opaque;
    if (!pouf_gve_ram(s, addr, len)) return -1;
    return pci_dma_write(&s->parent_obj, addr, data, len) == MEMTX_OK ? 0 : -1;
}

static void pouf_gve_schedule_tx_retry(PoufGVE *s, int status)
{
    /* Preserve an existing deadline: repeated doorbells must not postpone it. */
    if ((status == -2 || status == -3) && !s->frame &&
        !timer_pending(s->tx_retry_timer)) {
        timer_mod(s->tx_retry_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1);
    }
}

static void pouf_gve_tx_retry_tick(void *opaque)
{
    PoufGVE *s = opaque;
    if (getenv("POUF_GVE_TRACE")) {
        fprintf(stderr, "gve TX retry timer fired\n");
    }
    pouf_gve_schedule_tx_retry(s, PoufGVEPumpTX(s->handle));
}

static void pouf_gve_send_bh(void *opaque)
{
    PoufGVE *s = opaque;
    uint8_t *frame = s->frame;
    size_t len = s->frame_len;
    s->frame = NULL;
    s->frame_len = 0;
    if (frame) {
        qemu_send_packet(qemu_get_queue(s->nic), frame, len);
        g_free(frame);
        pouf_gve_schedule_tx_retry(s, PoufGVEPumpTX(s->handle));
    }
}

static int pouf_gve_send(void *opaque, const void *data, size_t len)
{
    PoufGVE *s = opaque;
    if (s->frame || !len || len > 65535) return -1;
    if (s->test_rejections_remaining) {
        static const char marker[] = "POUF_GVNIC_RETRY_TOKEN_V1";
        const uint8_t *frame = data;
        for (size_t i = 0; i + sizeof(marker) - 1 <= len; i++) {
            if (memcmp(frame + i, marker, sizeof(marker) - 1) == 0) {
                s->test_rejections_remaining--;
                if (getenv("POUF_GVE_TRACE")) {
                    fprintf(stderr, "gve test rejected matching frame\n");
                }
                return -1;
            }
        }
    }
    s->frame = g_memdup2(data, len);
    s->frame_len = len;
    qemu_bh_schedule(s->send_bh);
    return 0;
}

static void pouf_gve_irq(void *opaque, uint16_t vector)
{
    PoufGVE *s = opaque;
    if (vector < 2 * s->queue_pairs + 1) msix_notify(&s->parent_obj, vector);
}

static void pouf_gve_cancel_send(PoufGVE *s)
{
    qemu_bh_cancel(s->send_bh);
    timer_del(s->tx_retry_timer);
    g_clear_pointer(&s->frame, g_free);
    s->frame_len = 0;
}

/* The core owns report configuration; this timer never retains a guest address. */
static void pouf_gve_schedule_stats(PoufGVE *s)
{
    uint64_t interval = PoufGVEStatsInterval(s->handle);
    if (interval == s->stats_interval) return;
    s->stats_interval = interval;
    timer_del(s->stats_timer);
    if (interval) timer_mod(s->stats_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + interval);
}

static void pouf_gve_stats_tick(void *opaque)
{
    PoufGVE *s = opaque;
    PoufGVERefreshStats(s->handle);
    s->stats_interval = 0;
    pouf_gve_schedule_stats(s);
}

static uint64_t pouf_gve_reg_read(void *opaque, hwaddr addr, unsigned size)
{
    PoufGVE *s = opaque;
    uint32_t result = UINT32_MAX;
    if (addr <= UINT32_MAX) PoufGVERead(s->handle, addr, size, &result);
    return result;
}

static void pouf_gve_reg_write(void *opaque, hwaddr addr, uint64_t value,
                                unsigned size)
{
    PoufGVE *s = opaque;
    if (addr > UINT32_MAX || value > UINT32_MAX) return;
    if (size == 4 && ((addr == 0x10 && value == 0) ||
                      (addr == 0x04 && value == 2))) pouf_gve_cancel_send(s);
    PoufGVEWrite(s->handle, addr, size, value);
    if (size == 4 && (addr == 0x14 || addr == 0x10 || addr == 0x04))
        pouf_gve_schedule_stats(s);
    if (size == 4 && addr == 0x14 && s->nic)
        qemu_flush_queued_packets(qemu_get_queue(s->nic));
}

static void pouf_gve_db_write(void *opaque, hwaddr addr, uint64_t value,
                               unsigned size)
{
    PoufGVE *s = opaque;
    int status;
    if (size != 4 || addr % 4 || addr >= 16 * s->queue_pairs || value > UINT32_MAX) return;
    status = PoufGVEDoorbell(s->handle, addr / 4, value);
    pouf_gve_schedule_tx_retry(s, status);
    if (addr >= 12 * s->queue_pairs) qemu_flush_queued_packets(qemu_get_queue(s->nic));
}

static const MemoryRegionOps pouf_gve_reg_ops = {
    .read = pouf_gve_reg_read, .write = pouf_gve_reg_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = false },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};
static const MemoryRegionOps pouf_gve_db_ops = {
    .write = pouf_gve_db_write, .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4, .unaligned = false },
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};

static ssize_t pouf_gve_receive(NetClientState *nc, const uint8_t *data, size_t len)
{
    PoufGVE *s = qemu_get_nic_opaque(nc);
    int accepted = 0;
    int status;
    status = PoufGVEReceive(s->handle, (void *)data, len, &accepted);
    if (!accepted) return 0;
    if (status != 0) PoufGVERetryRX(s->handle);
    return len;
}
static void pouf_gve_link_changed(NetClientState *nc)
{
    PoufGVE *s = qemu_get_nic_opaque(nc);
    PoufGVESetLink(s->handle, !nc->link_down);
}
static NetClientInfo pouf_gve_net_info = {
    .type = NET_CLIENT_DRIVER_NIC, .size = sizeof(NICState),
    .receive = pouf_gve_receive, .link_status_changed = pouf_gve_link_changed,
};

static void pouf_gve_reset(DeviceState *dev)
{
    PoufGVE *s = POUF_GVE(dev);
    pouf_gve_cancel_send(s);
    timer_del(s->stats_timer);
    s->stats_interval = 0;
    if (s->handle) PoufGVEReset(s->handle);
}

static void pouf_gve_realize(PCIDevice *dev, Error **errp)
{
    PoufGVE *s = POUF_GVE(dev);
    PoufENACallbacks cb = { s, pouf_gve_read, pouf_gve_write, pouf_gve_send, pouf_gve_irq };
    if (s->queue_pairs < 1 || s->queue_pairs > 8) {
        error_setg(errp, "queue-pairs must be between 1 and 8");
        return;
    }
    qemu_macaddr_default_if_unset(&s->conf.macaddr);
    s->send_bh = qemu_bh_new(pouf_gve_send_bh, s);
    s->tx_retry_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, pouf_gve_tx_retry_tick, s);
    s->stats_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, pouf_gve_stats_tick, s);
    s->test_rejections_remaining =
        g_strcmp0(getenv("POUF_TEST_GVNIC_TX_RETRY"), "1") == 0 ? 3 : 0;
    s->handle = PoufGVECreate(&cb, s->conf.macaddr.a, 2 * s->queue_pairs + 1);
    if (!s->handle) {
        error_setg(errp, "could not create Pouf gVNIC core");
        timer_free(s->stats_timer);
        s->stats_timer = NULL;
        timer_free(s->tx_retry_timer);
        s->tx_retry_timer = NULL;
        qemu_bh_delete(s->send_bh);
        s->send_bh = NULL;
        return;
    }
    memory_region_init_io(&s->registers, OBJECT(s), &pouf_gve_reg_ops, s, TYPE_POUF_GVE, 0x1000);
    memory_region_init_io(&s->doorbells, OBJECT(s), &pouf_gve_db_ops, s, TYPE_POUF_GVE "-db", 0x1000);
    pci_register_bar(dev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->registers);
    pci_register_bar(dev, 2, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->doorbells);
    if (msix_init_exclusive_bar(dev, 2 * s->queue_pairs + 1, 1, errp) < 0) {
        PoufGVEDestroy(s->handle);
        timer_free(s->stats_timer);
        s->stats_timer = NULL;
        timer_free(s->tx_retry_timer);
        s->tx_retry_timer = NULL;
        s->handle = 0;
        qemu_bh_delete(s->send_bh);
        s->send_bh = NULL;
        return;
    }
    for (unsigned vector = 0; vector < 2 * s->queue_pairs + 1; vector++) msix_vector_use(dev, vector);
    s->nic = qemu_new_nic(&pouf_gve_net_info, &s->conf, TYPE_POUF_GVE,
                          dev->qdev.id, &dev->qdev.mem_reentrancy_guard, s);
    pouf_gve_link_changed(qemu_get_queue(s->nic));
    qemu_format_nic_info_str(qemu_get_queue(s->nic), s->conf.macaddr.a);
}

static void pouf_gve_exit(PCIDevice *dev)
{
    PoufGVE *s = POUF_GVE(dev);
    pouf_gve_cancel_send(s);
    timer_free(s->tx_retry_timer);
    timer_free(s->stats_timer);
    qemu_del_nic(s->nic);
    qemu_bh_delete(s->send_bh);
    g_free(s->frame);
    PoufGVEDestroy(s->handle);
    for (unsigned vector = 0; vector < 2 * s->queue_pairs + 1; vector++) msix_vector_unuse(dev, vector);
    msix_uninit_exclusive_bar(dev);
}
static Property pouf_gve_properties[] = {
    DEFINE_NIC_PROPERTIES(PoufGVE, conf),
    DEFINE_PROP_UINT32("queue-pairs", PoufGVE, queue_pairs, 2),
    DEFINE_PROP_END_OF_LIST(),
};
static const VMStateDescription pouf_gve_vmstate = {
    .name = TYPE_POUF_GVE, .unmigratable = 1,
};
static void pouf_gve_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *pc = PCI_DEVICE_CLASS(klass);
    pc->realize = pouf_gve_realize;
    pc->exit = pouf_gve_exit;
    pc->vendor_id = 0x1ae0;
    pc->device_id = 0x0042;
    pc->class_id = PCI_CLASS_NETWORK_ETHERNET;
    dc->reset = pouf_gve_reset;
    dc->vmsd = &pouf_gve_vmstate;
    device_class_set_props(dc, pouf_gve_properties);
    dc->hotpluggable = false;
}
static const TypeInfo pouf_gve_info = {
    .name = TYPE_POUF_GVE, .parent = TYPE_PCI_DEVICE,
    .instance_size = sizeof(PoufGVE), .class_init = pouf_gve_class_init,
    .interfaces = (const InterfaceInfo[]) { { INTERFACE_CONVENTIONAL_PCI_DEVICE }, { } },
};
static void pouf_gve_register(void) { type_register_static(&pouf_gve_info); }
type_init(pouf_gve_register)
