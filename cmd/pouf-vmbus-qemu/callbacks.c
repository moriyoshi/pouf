/* SPDX-License-Identifier: MIT OR Apache-2.0 */

//go:build linux && cgo

#include "pouf_vmbus.h"
#include <string.h>

int pouf_ops_valid(const PoufVMBusOps *ops) {
    return ops && ops->abi_version == POUF_VMBUS_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->info && ops->send && ops->receive;
}
int pouf_call_info(const PoufVMBusOps *ops, void *opaque, uint64_t *generation, uint32_t *open) {
    return ops->info(opaque, generation, open);
}
int pouf_call_send(const PoufVMBusOps *ops, void *opaque, uint16_t type,
                    uint16_t flags, uint64_t transaction, const uint8_t *data, size_t size) {
    return ops->send(opaque, type, flags, transaction, data, size);
}
int pouf_call_receive(const PoufVMBusOps *ops, void *opaque, uint16_t *type,
                       uint16_t *flags, uint64_t *transaction, uint8_t *data,
                       size_t capacity, size_t *size) {
    return ops->receive(opaque, type, flags, transaction, data, capacity, size);
}

int pouf_stor_ops_valid(const PoufStorOps *ops) {
    return ops && ops->abi_version == POUF_STOR_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->info && ops->read &&
        ops->write && ops->flush && ops->dma_read && ops->dma_write;
}
int pouf_stor_info(const PoufStorOps *ops, void *opaque, int64_t *capacity, uint32_t *readonly) {
    return ops->info(opaque, capacity, readonly);
}
int pouf_stor_read(const PoufStorOps *ops, void *opaque, int64_t offset, uint8_t *data, size_t size) {
    return ops->read(opaque, offset, data, size);
}
int pouf_stor_write(const PoufStorOps *ops, void *opaque, int64_t offset, const uint8_t *data, size_t size) {
    return ops->write(opaque, offset, data, size);
}
int pouf_stor_flush(const PoufStorOps *ops, void *opaque) {
    return ops->flush(opaque);
}
int pouf_stor_dma_read(const PoufStorOps *ops, void *request, uint64_t offset, uint8_t *data, size_t size) {
    return ops->dma_read(request, offset, data, size);
}
int pouf_stor_dma_write(const PoufStorOps *ops, void *request, uint64_t offset, const uint8_t *data, size_t size) {
    return ops->dma_write(request, offset, data, size);
}

int pouf_partition_ops_valid(const PoufPartitionOps *ops) {
    return ops && ops->abi_version == POUF_PARTITION_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->validate && ops->read &&
        ops->write && ops->load32 && ops->store32 && ops->or32 && ops->inject;
}
int pouf_partition_validate(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint64_t size) {
    return ops->validate(opaque, gpa, size);
}
int pouf_partition_read(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint8_t *data, size_t size) {
    return ops->read(opaque, gpa, data, size);
}
int pouf_partition_write(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, const uint8_t *data, size_t size) {
    return ops->write(opaque, gpa, data, size);
}
int pouf_partition_load32(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint32_t *value) {
    return ops->load32(opaque, gpa, value);
}
int pouf_partition_store32(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint32_t value) {
    return ops->store32(opaque, gpa, value);
}
int pouf_partition_or32(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint32_t mask, uint32_t *previous) {
    return ops->or32(opaque, gpa, mask, previous);
}
int pouf_partition_inject(const PoufPartitionOps *ops, void *opaque, uint32_t vp, uint8_t vector) {
    return ops->inject(opaque, vp, vector);
}
int pouf_partition_disk_ops_valid(const PoufPartitionDiskOps *ops) {
    return ops && ((ops->abi_version == POUF_PARTITION_DISK_ABI_VERSION_1 &&
          ops->struct_size == offsetof(PoufPartitionDiskOps, discard_supported)) ||
         (ops->abi_version == POUF_PARTITION_DISK_ABI_VERSION &&
          ops->struct_size == sizeof(*ops) &&
          ((!ops->discard_supported && !ops->discard) || (ops->discard_supported && ops->discard)))) &&
        ops->open && ops->read && ops->write && ops->flush && ops->close;
}
int pouf_partition_disk_ops_copy(PoufPartitionDiskOps *dst, const PoufPartitionDiskOps *src) {
    if (!dst || !pouf_partition_disk_ops_valid(src)) return -1;
    memset(dst, 0, sizeof(*dst));
    memcpy(dst, src, src->struct_size);
    return 0;
}
int pouf_partition_disk_open(const PoufPartitionDiskOps *ops, void *opaque, void **lease, int64_t *capacity, uint32_t *readonly) {
    return ops->open(opaque, lease, capacity, readonly);
}
int pouf_partition_disk_read(const PoufPartitionDiskOps *ops, void *lease, int64_t offset, uint8_t *data, size_t size) {
    return ops->read(lease, offset, data, size);
}
int pouf_partition_disk_write(const PoufPartitionDiskOps *ops, void *lease, int64_t offset, const uint8_t *data, size_t size) {
    return ops->write(lease, offset, data, size);
}
int pouf_partition_disk_flush(const PoufPartitionDiskOps *ops, void *lease) {
    return ops->flush(lease);
}
int pouf_partition_disk_close(const PoufPartitionDiskOps *ops, void *lease) {
    return ops->close(lease);
}
int pouf_partition_disk_discard_supported(const PoufPartitionDiskOps *ops, void *lease) {
    return ops->discard_supported ? ops->discard_supported(lease) : 0;
}
int pouf_partition_disk_discard(const PoufPartitionDiskOps *ops, void *lease, int64_t offset, int64_t length) {
    return ops->discard ? ops->discard(lease, offset, length) : -1;
}
int pouf_partition_net_ops_valid(const PoufPartitionNetOps *ops) {
    return ops && (ops->abi_version == POUF_PARTITION_NET_ABI_VERSION_1 ||
                   ops->abi_version == POUF_PARTITION_NET_ABI_VERSION) &&
        ops->struct_size == sizeof(*ops) && ops->open && ops->send && ops->receive && ops->close;
}
int pouf_partition_net_open(const PoufPartitionNetOps *ops, void *opaque, void **lease) {
    return ops->open(opaque, lease);
}
int pouf_partition_net_send(const PoufPartitionNetOps *ops, void *lease, const uint8_t *frame, size_t size) {
    return ops->send(lease, frame, size);
}
int pouf_partition_net_receive(const PoufPartitionNetOps *ops, void *lease, uint8_t *frame, size_t capacity, size_t *size) {
    return ops->receive(lease, frame, capacity, size);
}
int pouf_partition_net_close(const PoufPartitionNetOps *ops, void *lease) {
    return ops->close(lease);
}
int pouf_partition_devices_valid(const PoufPartitionDevices *devices) {
    return devices && ((devices->abi_version == POUF_PARTITION_DEVICES_ABI_VERSION_1 &&
        devices->struct_size == offsetof(PoufPartitionDevices, optical_ops)) ||
        (devices->abi_version == POUF_PARTITION_DEVICES_ABI_VERSION_2 &&
        devices->struct_size == offsetof(PoufPartitionDevices, enable_kvp)) ||
        (devices->abi_version == POUF_PARTITION_DEVICES_ABI_VERSION_3 &&
        devices->struct_size == offsetof(PoufPartitionDevices, resource_ops) && devices->enable_kvp <= 1 && devices->reserved == 0) ||
        (devices->abi_version == POUF_PARTITION_DEVICES_ABI_VERSION &&
        devices->struct_size == sizeof(*devices) && devices->enable_kvp <= 1 && devices->reserved == 0));
}
int pouf_partition_x64_ops_valid(const PoufPartitionX64Ops *ops) {
    return ops && ops->abi_version == POUF_PARTITION_X64_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->validate_page &&
        ops->hypercall_overlay && ops->assist_overlay;
}
int pouf_partition_x64_validate(const PoufPartitionX64Ops *ops, void *opaque, uint64_t gpa) {
    return ops->validate_page(opaque, gpa);
}
int pouf_partition_x64_hypercall_overlay(const PoufPartitionX64Ops *ops, void *opaque, int old_enabled, uint64_t old_gpa, int new_enabled, uint64_t new_gpa) {
    return ops->hypercall_overlay(opaque, old_enabled, old_gpa, new_enabled, new_gpa);
}
int pouf_partition_x64_assist_overlay(const PoufPartitionX64Ops *ops, void *opaque, uint32_t vp, int old_enabled, uint64_t old_gpa, int new_enabled, uint64_t new_gpa) {
    return ops->assist_overlay(opaque, vp, old_enabled, old_gpa, new_enabled, new_gpa);
}

int pouf_partition_arm64_clock_ops_valid(const PoufPartitionARM64ClockOps *ops) {
    return ops && ops->abi_version == POUF_PARTITION_ARM64_CLOCK_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->read;
}
int pouf_partition_arm64_clock_read(const PoufPartitionARM64ClockOps *ops, void *opaque, uint64_t *ticks) {
    return ops->read(opaque, ticks);
}

int pouf_partition_auto_eoi_ops_valid(const PoufPartitionAutoEOIOps *ops) {
    return ops && ops->abi_version == POUF_PARTITION_AUTO_EOI_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->inject;
}
int pouf_partition_auto_eoi_inject(const PoufPartitionAutoEOIOps *ops, void *opaque, uint32_t vp, uint8_t vector) {
    return ops->inject(opaque, vp, vector);
}

int pouf_partition_synic_overlay_ops_valid(const PoufPartitionSynICOverlayOps *ops) {
    return ops && ops->abi_version == POUF_PARTITION_SYNIC_OVERLAY_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->set_pages;
}
int pouf_partition_synic_overlay_set(const PoufPartitionSynICOverlayOps *ops, void *opaque,
                                     uint32_t vp, uint64_t old_message, uint64_t old_event,
                                     uint64_t new_message, uint64_t new_event) {
    return ops->set_pages(opaque, vp, old_message, old_event, new_message, new_event);
}

int pouf_msvm_x64_ops_valid(const PoufMSVMX64Ops *ops) {
    return ops && ops->abi_version == POUF_MSVM_X64_ABI_VERSION &&
        ops->struct_size >= sizeof(*ops) && ops->now_ns && ops->generation_notify &&
        ops->watchdog_expired && ops->boot_finalize && ops->diagnostics && ops->event_log;
}
int64_t pouf_msvm_x64_now(const PoufMSVMX64Ops *ops, void *opaque) { return ops->now_ns(opaque); }
int pouf_msvm_x64_notify(const PoufMSVMX64Ops *ops, void *opaque) { return ops->generation_notify(opaque); }
int pouf_msvm_x64_watchdog(const PoufMSVMX64Ops *ops, void *opaque) { return ops->watchdog_expired(opaque); }
int pouf_msvm_x64_finalize(const PoufMSVMX64Ops *ops, void *opaque, uint32_t bits) { return ops->boot_finalize(opaque, bits); }
int pouf_msvm_x64_diagnostics(const PoufMSVMX64Ops *ops, void *opaque, uint64_t gpa) { return ops->diagnostics(opaque, gpa); }
int pouf_msvm_x64_event_log(const PoufMSVMX64Ops *ops, void *opaque, uint64_t gpa) { return ops->event_log(opaque, gpa); }

int pouf_partition_lazy_timer_ops_valid(const PoufPartitionLazyTimerOps *ops) {
    return ops && ops->abi_version == POUF_PARTITION_LAZY_TIMER_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->available;
}
int pouf_partition_lazy_timer_available(const PoufPartitionLazyTimerOps *ops, void *opaque, uint32_t vp, uint32_t *available) {
    return ops->available(opaque, vp, available);
}

int pouf_partition_timer_pump_ops_valid(const PoufPartitionTimerPumpOps *ops) {
    return ops && ops->abi_version == POUF_PARTITION_TIMER_PUMP_ABI_VERSION &&
        ops->struct_size == sizeof(*ops) && ops->arm && ops->cancel;
}
int pouf_partition_timer_pump_arm(const PoufPartitionTimerPumpOps *ops, void *opaque, uint64_t deadline, uint64_t token) {
    return ops->arm(opaque, deadline, token);
}
int pouf_partition_timer_pump_cancel(const PoufPartitionTimerPumpOps *ops, void *opaque) {
    return ops->cancel(opaque);
}
