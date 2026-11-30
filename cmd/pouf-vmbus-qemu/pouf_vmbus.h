/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef POUF_VMBUS_H
#define POUF_VMBUS_H
#include <stddef.h>
#include <stdint.h>

#define POUF_VMBUS_ABI_VERSION 1
#define POUF_IO_OK 0
#define POUF_IO_AGAIN 1
#define POUF_IO_CLOSED 2

/* All callbacks run synchronously on the calling native OS thread.
 * They may not retain Go packet buffers or reenter the Go service.
 * The owner must quiesce timers/callbacks before Close or opaque destruction.
 * QEMU provides the VMBus bus/rings/interrupts; Go owns the IC service protocol.
 */
typedef struct PoufVMBusOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*info)(void *opaque, uint64_t *generation, uint32_t *open);
    int (*send)(void *opaque, uint16_t type, uint16_t flags, uint64_t transaction,
                const uint8_t *data, size_t size);
    int (*receive)(void *opaque, uint16_t *type, uint16_t *flags,
                   uint64_t *transaction, uint8_t *data, size_t capacity,
                   size_t *size);
} PoufVMBusOps;

int pouf_ops_valid(const PoufVMBusOps *ops);
int pouf_call_info(const PoufVMBusOps *ops, void *opaque, uint64_t *generation, uint32_t *open);
int pouf_call_send(const PoufVMBusOps *ops, void *opaque, uint16_t type,
                    uint16_t flags, uint64_t transaction, const uint8_t *data, size_t size);
int pouf_call_receive(const PoufVMBusOps *ops, void *opaque, uint16_t *type,
                       uint16_t *flags, uint64_t *transaction, uint8_t *data,
                       size_t capacity, size_t *size);

/* Independent storage ABI. Disk callbacks return 0 only for complete I/O.
 * request is a borrowed C-owned DMA view valid for this Process call only.
 * Disk and DMA callbacks obey the same thread/buffer rules as heartbeat.
 * Reserve a 64-byte VMBus completion BEFORE Process. Never retry an executed
 * request after a send failure; stop the VM instead. No Go pointer is retained.
 */
#define POUF_STOR_ABI_VERSION 1
typedef struct PoufStorOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*info)(void *opaque, int64_t *capacity, uint32_t *readonly);
    int (*read)(void *opaque, int64_t offset, uint8_t *data, size_t size);
    int (*write)(void *opaque, int64_t offset, const uint8_t *data, size_t size);
    int (*flush)(void *opaque);
    int (*dma_read)(void *request, uint64_t offset, uint8_t *data, size_t size);
    int (*dma_write)(void *request, uint64_t offset, const uint8_t *data, size_t size);
} PoufStorOps;
int pouf_stor_ops_valid(const PoufStorOps *ops);
int pouf_stor_info(const PoufStorOps *ops, void *opaque, int64_t *capacity, uint32_t *readonly);
int pouf_stor_read(const PoufStorOps *ops, void *opaque, int64_t offset, uint8_t *data, size_t size);
int pouf_stor_write(const PoufStorOps *ops, void *opaque, int64_t offset, const uint8_t *data, size_t size);
int pouf_stor_flush(const PoufStorOps *ops, void *opaque);
int pouf_stor_dma_read(const PoufStorOps *ops, void *request, uint64_t offset, uint8_t *data, size_t size);
int pouf_stor_dma_write(const PoufStorOps *ops, void *request, uint64_t offset, const uint8_t *data, size_t size);

/* Standalone SynIC/VMBus partition ABI. All callbacks execute on the invoking
 * OS thread and must not reenter Pouf or retain supplied buffers. The owner
 * serializes RAM mapping changes, stops vCPUs before reset/close, supplies
 * sequentially consistent atomic guest-word operations, and drives Tick even
 * when the guest is idle. Validate accepts only writable normal guest RAM.
 * IRQ returns OK when accepted or AGAIN when it must be retried. A failed
 * memory/IRQ callback stops the partition; the owner must not resume the VM.
 * Hypercall caller privilege, hypercall page overlay, CPU interception and
 * registration of additional devices remain the VM backend's responsibility.
 * Create returns a nonzero opaque handle with initial generation 1. Reset
 * writes the current generation even on failure; keep the VM stopped and retry
 * failed cleanup. Close has the same retry requirement. Exported entry points
 * are declared by the generated c-archive header. Hypercall status is valid
 * only when the entry point returns zero. BAD_REGISTER means the frontend must
 * produce a guest register fault; STALE rejects old callbacks; GUEST_MEMORY
 * requires the frontend to handle a failed hypercall input access. All other
 * negative results are backend or partition failures.
 */
#define POUF_PARTITION_ABI_VERSION 1
#define POUF_PARTITION_BAD_REGISTER (-2)
#define POUF_PARTITION_STALE (-3)
#define POUF_PARTITION_GUEST_MEMORY (-4)
#define POUF_PARTITION_BAD_INSTRUCTION (-5)
typedef struct PoufPartitionOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*validate)(void *opaque, uint64_t gpa, uint64_t size);
    int (*read)(void *opaque, uint64_t gpa, uint8_t *data, size_t size);
    int (*write)(void *opaque, uint64_t gpa, const uint8_t *data, size_t size);
    int (*load32)(void *opaque, uint64_t gpa, uint32_t *value);
    int (*store32)(void *opaque, uint64_t gpa, uint32_t value);
    int (*or32)(void *opaque, uint64_t gpa, uint32_t mask, uint32_t *previous);
    int (*inject)(void *opaque, uint32_t vp, uint8_t vector);
} PoufPartitionOps;
int pouf_partition_ops_valid(const PoufPartitionOps *ops);
int pouf_partition_validate(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint64_t size);
int pouf_partition_read(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint8_t *data, size_t size);
int pouf_partition_write(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, const uint8_t *data, size_t size);
int pouf_partition_load32(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint32_t *value);
int pouf_partition_store32(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint32_t value);
int pouf_partition_or32(const PoufPartitionOps *ops, void *opaque, uint64_t gpa, uint32_t mask, uint32_t *previous);
int pouf_partition_inject(const PoufPartitionOps *ops, void *opaque, uint32_t vp, uint8_t vector);

/* One disposable disk offer per partition. open returns an owned native lease,
 * fixed sector-aligned capacity and readonly=0/1. On failure open must not
 * return a lease. Each successful open has exactly one successful close;
 * close must be retryable after failure and flush/quiesce the lease. Read and
 * write return zero only after complete I/O. Buffers are borrowed for the call.
 * Callbacks obey the partition ABI's thread and reentrancy rules. The owner is
 * responsible for ensuring all writes go to a disposable disk, not the source.
 */
/* Version 2 optionally supplies both discard callbacks. Supported discard
 * must preserve capacity and make subsequent reads of the range return zero. */
#define POUF_PARTITION_DISK_ABI_VERSION_1 1
#define POUF_PARTITION_DISK_ABI_VERSION 2
typedef struct PoufPartitionDiskOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*open)(void *opaque, void **lease, int64_t *capacity, uint32_t *readonly);
    int (*read)(void *lease, int64_t offset, uint8_t *data, size_t size);
    int (*write)(void *lease, int64_t offset, const uint8_t *data, size_t size);
    int (*flush)(void *lease);
    int (*close)(void *lease);
    int (*discard_supported)(void *lease);
    int (*discard)(void *lease, int64_t offset, int64_t length);
} PoufPartitionDiskOps;
int pouf_partition_disk_ops_valid(const PoufPartitionDiskOps *ops);
int pouf_partition_disk_ops_copy(PoufPartitionDiskOps *dst, const PoufPartitionDiskOps *src);
int pouf_partition_disk_open(const PoufPartitionDiskOps *ops, void *opaque, void **lease, int64_t *capacity, uint32_t *readonly);
int pouf_partition_disk_read(const PoufPartitionDiskOps *ops, void *lease, int64_t offset, uint8_t *data, size_t size);
int pouf_partition_disk_write(const PoufPartitionDiskOps *ops, void *lease, int64_t offset, const uint8_t *data, size_t size);
int pouf_partition_disk_flush(const PoufPartitionDiskOps *ops, void *lease);
int pouf_partition_disk_close(const PoufPartitionDiskOps *ops, void *lease);
int pouf_partition_disk_discard_supported(const PoufPartitionDiskOps *ops, void *lease);
int pouf_partition_disk_discard(const PoufPartitionDiskOps *ops, void *lease, int64_t offset, int64_t length);

/* Nonblocking Ethernet backend. send/receive return OK on complete frame,
 * AGAIN without consuming or producing a frame, or a negative fatal error.
 * A receive callback returning OK sets size to 14..1514 bytes for version 1,
 * or 14..1518 for version 2 (including a full-sized 802.1Q frame). Buffers are
 * borrowed only for the call; callbacks must not retain them or reenter Pouf.
 * open and close follow the disk lease lifecycle and must be retryable. The
 * VM owner supplies the network isolation policy and calls Tick to poll RX.
 */
#define POUF_PARTITION_NET_ABI_VERSION_1 1
#define POUF_PARTITION_NET_ABI_VERSION 2
#define POUF_PARTITION_MAX_FRAME_V1 1514
#define POUF_PARTITION_MAX_FRAME 1518
typedef struct PoufPartitionNetOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*open)(void *opaque, void **lease);
    int (*send)(void *lease, const uint8_t *frame, size_t size);
    int (*receive)(void *lease, uint8_t *frame, size_t capacity, size_t *size);
    int (*close)(void *lease);
} PoufPartitionNetOps;
int pouf_partition_net_ops_valid(const PoufPartitionNetOps *ops);
int pouf_partition_net_open(const PoufPartitionNetOps *ops, void *opaque, void **lease);
int pouf_partition_net_send(const PoufPartitionNetOps *ops, void *lease, const uint8_t *frame, size_t size);
int pouf_partition_net_receive(const PoufPartitionNetOps *ops, void *lease, uint8_t *frame, size_t capacity, size_t *size);
int pouf_partition_net_close(const PoufPartitionNetOps *ops, void *lease);

/* Optional devices passed to PoufPartitionCreateWithDevices. A NULL ops
 * pointer omits that device. Device configuration and ops are copied during
 * creation; opaque pointers must remain valid until partition close. Version 2
 * optionally adds a separate, read-only 2048-byte-sector optical device.
 * Version 3 optionally offers KVP; version 4 adds a separate writable disk.
 * Earlier layouts remain accepted.
 */
#define POUF_PARTITION_DEVICES_ABI_VERSION_1 1
#define POUF_PARTITION_DEVICES_ABI_VERSION_2 2
#define POUF_PARTITION_DEVICES_ABI_VERSION_3 3
#define POUF_PARTITION_DEVICES_ABI_VERSION 4
typedef struct PoufPartitionDevices {
    uint32_t abi_version;
    uint32_t struct_size;
    const PoufPartitionDiskOps *disk_ops;
    void *disk_opaque;
    uint8_t disk_id[16];
    const char *disk_serial;
    size_t disk_serial_size;
    const PoufPartitionNetOps *net_ops;
    void *net_opaque;
    uint8_t net_id[16];
    uint8_t mac[6];
    const PoufPartitionDiskOps *optical_ops;
    void *optical_opaque;
    uint8_t optical_id[16];
    const char *optical_serial;
    size_t optical_serial_size;
    uint32_t enable_kvp;
    uint32_t reserved;
    const PoufPartitionDiskOps *resource_ops;
    void *resource_opaque;
    uint8_t resource_id[16];
    const char *resource_serial;
    size_t resource_serial_size;
} PoufPartitionDevices;
int pouf_partition_devices_valid(const PoufPartitionDevices *devices);

/* PoufPartitionKVPSnapshot writes opens, negotiations, active, requests and
 * replies. It fails for partitions without KVP and preserves the output on
 * failure. The owner must serialize it with other partition operations. */

/* Asynchronous KVP set/delete requests. Begin copies UTF-8 input and returns
 * a nonzero token; at most one request may be outstanding per partition.
 * The owner must continue pumping the partition while the request is pending.
 * Poll sets complete=0 while pending; on completion it sets complete=1 and
 * returns the guest operation result (including errors). Cancel releases the
 * request, but a request already sent to the guest can still take effect.
 * Reset and close cancel outstanding requests. Calls are serialized with all
 * other partition operations and never block waiting for guest progress. */
#define POUF_KVP_SET 1
#define POUF_KVP_DELETE 2

/* ARM64 HVC frontend: create a partition without x64 overlay callbacks, then
 * pass the trapped immediate and four in/out guest X0-X3 values to
 * PoufPartitionExecuteARM64. The frontend validates the instruction, caller
 * privilege, and partition access and intercepts the supported SMCCC IDs.
 * It handles other SMCCC functions and installs all returned registers. The
 * call preserves the array on errors; successful Hyper-V calls return their
 * full 64-bit status in X0, including rep progress. A UID query returns X0-X3.
 * This interface does not supply GIC routing or a VM backend.
 * For a single-element fast Get/Set VP Registers call, use
 * PoufPartitionExecuteARM64Fast with an array containing X0-X17. Both
 * calling conventions are supported; the array remains unchanged on error.
 */

/* PoufPartitionHeartbeatSnapshot returns four uint64_t values: negotiated,
 * alive, requests sent and replies. The output array remains unchanged on
 * error or stale generation. This is observational state, not a timer pump.
 */

/* Optional ARM64 partition reference counter. The callback returns elapsed
 * virtual partition time in 100 ns ticks; successive guest reads must strictly
 * increase while a VP runs. It must freeze when all VPs are suspended and
 * remain monotonic through reset. Callbacks cannot reenter Pouf. The VM owns
 * the opaque object until Close. Only configured partitions advertise access.
 */
#define POUF_PARTITION_ARM64_CLOCK_ABI_VERSION 1
typedef struct PoufPartitionARM64ClockOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*read)(void *opaque, uint64_t *ticks);
} PoufPartitionARM64ClockOps;
int pouf_partition_arm64_clock_ops_valid(const PoufPartitionARM64ClockOps *ops);
int pouf_partition_arm64_clock_read(const PoufPartitionARM64ClockOps *ops, void *opaque, uint64_t *ticks);

/* The reference-counter callback is architecture-independent. This alias
 * preserves the original ARM64 ABI and is also used by the opt-in x64 clock
 * constructor. Guest access must be stopped while the clock is paused. The
 * x64 constructor accepts a null AutoEOI callback to disable that feature. */
/* PoufPartitionCreateWithX64Timers enables four synthetic timers per vCPU
 * with message and direct interrupt delivery. The owner must call Tick
 * regularly while the VM runs, including while vCPUs are idle. Lazy mode is
 * is rejected by that constructor. The separate lazy-timer constructor
 * requires its availability callback. The owner must expose only supported
 * features to guests. */
typedef PoufPartitionARM64ClockOps PoufPartitionReferenceClockOps;
#define POUF_PARTITION_REFERENCE_CLOCK_ABI_VERSION POUF_PARTITION_ARM64_CLOCK_ABI_VERSION

/* Optional SynIC message/event page overlay for the x64 partition. Zero is
 * an absent page. Atomically replace both page mappings for vp, zero new
 * overlays, restore the underlying mappings on disable, and reject collisions
 * with other VM-owned overlays. The owner must stop all vCPUs and serialize
 * DMA and mapping changes while invoking the partition. Return BAD_REGISTER
 * for an invalid guest mapping; on any failure leave both mappings unchanged.
 * The copied ops and opaque object must remain usable until Close succeeds.
 * PoufPartitionCreateWithX64SynIC accepts this callback plus the existing x64
 * CPU callbacks, optional AutoEOI and clock callbacks, and a 0/1 timer flag.
 * Timers require a clock. All other constructor contracts remain in force. */
#define POUF_PARTITION_SYNIC_OVERLAY_ABI_VERSION 1
typedef struct PoufPartitionSynICOverlayOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*set_pages)(void *opaque, uint32_t vp, uint64_t old_message,
                     uint64_t old_event, uint64_t new_message, uint64_t new_event);
} PoufPartitionSynICOverlayOps;
int pouf_partition_synic_overlay_ops_valid(const PoufPartitionSynICOverlayOps *ops);
int pouf_partition_synic_overlay_set(const PoufPartitionSynICOverlayOps *ops, void *opaque,
                                     uint32_t vp, uint64_t old_message, uint64_t old_event,
                                     uint64_t new_message, uint64_t new_event);

/* PoufPartitionTimerNextWake returns the next partition-clock wake in 100 ns
 * ticks, bounded by max_poll. After a completed Tick, already-due timers are
 * retried after retry ticks; both bounds are positive and retry <= max_poll.
 * Recompute after timer writes, Tick, reset, clock, interrupt or VP availability
 * changes. The owner must wake immediately when a blocked condition clears,
 * schedule on the same pausable VM clock, and poll while VPs are halted. Other
 * devices may need earlier wakes. armed reports a representable synthetic
 * timer, not other VMBus work. Outputs remain unchanged on failure. */

/* Host event-loop timer for the optional partition timer pump. arm replaces
 * any previous arm and schedules an absolute 100 ns partition-clock deadline,
 * including while VPs are halted; cancel disarms it. Queued old tokens may be
 * delivered later. Callbacks must not reenter Pouf; the owner serializes all
 * partition calls and ensures the opaque state survives until pump close.
 * Create starts paused; Resume, Refresh and Wake accept VM time in ns. Sample
 * that time after entering the owner's serialization boundary, so concurrent
 * callers cannot submit samples in reverse order. Call
 * Refresh after register, interrupt-readiness or VP availability changes.
 * PumpClose must complete before partition Reset/Close. A failed cancel
 * requires the owner to stop the VM and retry PumpClose. Its closed output
 * reports cleanup completion even if a prior fatal error is still returned. */
#define POUF_PARTITION_TIMER_PUMP_ABI_VERSION 1
typedef struct PoufPartitionTimerPumpOps {
    uint32_t abi_version, struct_size;
    int (*arm)(void *opaque, uint64_t deadline, uint64_t token);
    int (*cancel)(void *opaque);
} PoufPartitionTimerPumpOps;
int pouf_partition_timer_pump_ops_valid(const PoufPartitionTimerPumpOps *ops);
int pouf_partition_timer_pump_arm(const PoufPartitionTimerPumpOps *ops, void *opaque, uint64_t deadline, uint64_t token);
int pouf_partition_timer_pump_cancel(const PoufPartitionTimerPumpOps *ops, void *opaque);

/* Optional lazy-timer VP availability contract. available returns 0/1 in
 * the output and POUF_IO_OK on success. A halted VP that can be woken by an
 * interrupt is available; a suspended or unscheduled VP is unavailable.
 * The VM owner must invoke Tick when availability changes and must schedule
 * armed timer deadlines, including while the guest is halted. Callbacks must
 * not reenter the partition; their opaque state must outlive Close. */
#define POUF_PARTITION_LAZY_TIMER_ABI_VERSION 1
typedef struct PoufPartitionLazyTimerOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*available)(void *opaque, uint32_t vp, uint32_t *available);
} PoufPartitionLazyTimerOps;
int pouf_partition_lazy_timer_ops_valid(const PoufPartitionLazyTimerOps *ops);
int pouf_partition_lazy_timer_available(const PoufPartitionLazyTimerOps *ops, void *opaque, uint32_t vp, uint32_t *available);

/* x64 CPU overlay callbacks for PoufPartitionCreateWithX64. validate checks
 * that the entire 4 KiB page is inside the VM's GPA width even when disabled.
 * The hypercall overlay is readable/executable, not guest writable, and must
 * be backed by VM-provided hypercall code. The VP assist overlay is guest
 * readable/writable and initialized by the VM. Overlay changes are atomic:
 * on failure the previous mapping remains in place. Both preserve underlying
 * mappings and reject collisions with other hypervisor-owned pages. Return
 * BAD_REGISTER for a guest-invalid mapping and a different nonzero result for
 * a backend failure. Callbacks must not reenter Pouf. The backend must not
 * advertise features (including EOI assist) it does not implement.
 *
 * For intercepted x64 hypercalls, the backend verifies the instruction came
 * from the installed overlay, supplies the actual protected-mode/CPL state to
 * PoufPartitionExecuteX64, and converts BAD_INSTRUCTION to #UD. It must also
 * implement actual instruction interception. PoufPartitionExecuteX86Registers
 * accepts an in/out array of four registers in RAX,RBX,RCX,RDX order, and a
 * caller-mode flag equal to (EFER.LMA && CS.L). It preserves the array on
 * error and handles the x86 versus x64 input and result register conventions.
 * The frontend still enforces the instruction and overlay contracts.
 * PoufPartitionX64CPUID provides
 * a conservative Hyper-V CPUID profile only when page overlays, AutoEOI and
 * a reference clock are configured. The frontend must set CPUID.1:ECX[31],
 * route leaves 0x40000000..0x400000ff to it, and satisfy all other CPU, IRQ,
 * timing and mapping contracts. It must not advertise unsupported features.
 */
#define POUF_PARTITION_X64_ABI_VERSION 1
typedef struct PoufPartitionX64Ops {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*validate_page)(void *opaque, uint64_t gpa);
    int (*hypercall_overlay)(void *opaque, int old_enabled, uint64_t old_gpa,
                             int new_enabled, uint64_t new_gpa);
    int (*assist_overlay)(void *opaque, uint32_t vp, int old_enabled, uint64_t old_gpa,
                          int new_enabled, uint64_t new_gpa);
} PoufPartitionX64Ops;
int pouf_partition_x64_ops_valid(const PoufPartitionX64Ops *ops);
int pouf_partition_x64_validate(const PoufPartitionX64Ops *ops, void *opaque, uint64_t gpa);
int pouf_partition_x64_hypercall_overlay(const PoufPartitionX64Ops *ops, void *opaque, int old_enabled, uint64_t old_gpa, int new_enabled, uint64_t new_gpa);
int pouf_partition_x64_assist_overlay(const PoufPartitionX64Ops *ops, void *opaque, uint32_t vp, int old_enabled, uint64_t old_gpa, int new_enabled, uint64_t new_gpa);
/* Optional x64 AutoEOI interrupt delivery for PoufPartitionCreateWithX64AutoEOI.
 * A successful callback injects the vector without leaving it in the local
 * APIC in-service register. Return AGAIN to retain the interrupt for retry.
 * Callbacks have the same lifetime, serialization and thread requirements as
 * PoufPartitionOps. Existing constructors do not accept AutoEOI SINTs.
 */
#define POUF_PARTITION_AUTO_EOI_ABI_VERSION 1
typedef struct PoufPartitionAutoEOIOps {
    uint32_t abi_version;
    uint32_t struct_size;
    int (*inject)(void *opaque, uint32_t vp, uint8_t vector);
} PoufPartitionAutoEOIOps;
int pouf_partition_auto_eoi_ops_valid(const PoufPartitionAutoEOIOps *ops);
int pouf_partition_auto_eoi_inject(const PoufPartitionAutoEOIOps *ops, void *opaque, uint32_t vp, uint8_t vector);
/* X64 MSVM firmware platform callbacks. All run synchronously on the
 * calling native thread and must not reenter this service. now_ns is a
 * pause-aware VM clock expressed as Unix-epoch nanoseconds. boot_finalize
 * must configure the guest MTRRs, or return an error; failure is fatal to the
 * VM because partial CPU state changes cannot be rolled back here. The owner
 * must schedule Poll at the returned deadline even when the vCPU is idle and
 * recreate the service on VM reset. Generation notification and watchdog
 * callbacks must perform the relevant VM action, not merely acknowledge it.
 */
#define POUF_MSVM_X64_ABI_VERSION 1
typedef struct PoufMSVMX64Ops {
    uint32_t abi_version;
    uint32_t struct_size;
    int64_t (*now_ns)(void *opaque);
    int (*generation_notify)(void *opaque);
    int (*watchdog_expired)(void *opaque);
    int (*boot_finalize)(void *opaque, uint32_t physical_address_bits);
    int (*diagnostics)(void *opaque, uint64_t gpa);
    int (*event_log)(void *opaque, uint64_t gpa);
} PoufMSVMX64Ops;
int pouf_msvm_x64_ops_valid(const PoufMSVMX64Ops *ops);
int64_t pouf_msvm_x64_now(const PoufMSVMX64Ops *ops, void *opaque);
int pouf_msvm_x64_notify(const PoufMSVMX64Ops *ops, void *opaque);
int pouf_msvm_x64_watchdog(const PoufMSVMX64Ops *ops, void *opaque);
int pouf_msvm_x64_finalize(const PoufMSVMX64Ops *ops, void *opaque, uint32_t bits);
int pouf_msvm_x64_diagnostics(const PoufMSVMX64Ops *ops, void *opaque, uint64_t gpa);
int pouf_msvm_x64_event_log(const PoufMSVMX64Ops *ops, void *opaque, uint64_t gpa);

#endif
