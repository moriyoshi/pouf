/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef POUF_ENA_H
#define POUF_ENA_H
#include <stddef.h>
#include <stdint.h>

/* Callbacks are synchronous. They must not retain buffers or reenter this ABI.
 * Memory callbacks must access normal guest RAM only, transfer all bytes or
 * none, preserve write order, and provide atomic aligned 1/2/4-byte writes.
 * send returns zero only if the complete frame was accepted exactly once.
 * irq must preserve MSI-X masking and pending semantics in the PCI transport.
 */
/* A handle must be destroyed before its opaque callback state is freed. Calls
 * for one handle are serialized internally. Callbacks must not call any ENA
 * or GVE ABI function, including on another handle.
 *
 * ABI calls return 0 on success and -1 on failure; create returns 0 on failure.
 * A TX doorbell returns -2 when a frame was accepted but its completion must
 * be retried, so the caller does not resend it.
 * PoufENADoorbellQueue maps a BAR offset to the I/O queue ID whose SQ
 * doorbell it is, or returns -1; it covers every implemented queue ID.
 * The device completes a TX chain shorter than an Ethernet header as a TX
 * drop without calling send.
 * A TX doorbell or pump returns -3 when the send callback rejects a frame;
 * the backend can retry with PoufENAPumpTX after it becomes writable.
 * Receive sets accepted=1 when data was copied even if completion publication
 * failed. In that case retry the completion, not the input packet.
 * PoufENAReceiveAuto also returns the selected queue for that retry.
 * After an I/O completion write failure call PoufENARetryIO for that queue.
 * PoufENAPumpCompletions retries pending completions on all current queues;
 * it returns -2 if any remain blocked and never repeats packet delivery.
 * A TX pump also returns -2 if an accepted packet has a pending completion.
 * Reset and destroy require the host backend to quiesce pending callbacks.
 * PoufGVE functions share this callback contract and interpret register
 * values in host order; the PCI transport must apply big-endian MMIO.
 * GVE queue doorbell and pump return -2 for an accepted TX packet whose
 * completion is pending; call PoufGVEPumpTX to retry without resending.
 * They return -3 if the send callback rejected a frame; the queue retains it
 * and the owner must retry PoufGVEPumpTX when the backend can accept it.
 * A repeated rejection must not cause an unbounded busy loop.
 * A GVE receive with accepted=1 must never be replayed; if it returned an
 * error, call PoufGVERetryRX to publish its completion.
 */
typedef struct PoufENACallbacks {
    void *opaque;
    int (*read)(void *, uint64_t, void *, size_t);
    int (*write)(void *, uint64_t, const void *, size_t);
    int (*send)(void *, const void *, size_t);
    void (*irq)(void *, uint16_t);
} PoufENACallbacks;

/* Opt-in m6a BSP xAPIC compatibility decisions. These functions do not
 * intercept APIC accesses by themselves. The VM backend must serialize SVR
 * reads, policy decisions, register changes and interrupt routing. On handoff
 * apply the returned SVR and mask all implemented LVTs atomically. On reset,
 * reapply at the next firmware-to-guest handoff. For SUPPRESS_ICR, latch the
 * returned low ICR value with delivery idle and no new ESR error, without
 * dispatching an IPI. LVT masking applies only to implemented registers.
 * All other APIC behavior is owned by the backend. This deterministic subset
 * models one observed instance, not all Nitro systems.
 * PoufNitroLAPICStore and PoufNitroLAPICLoad are bounded instruction-
 * decoding helpers, not traps. Load returns a general-register index; the
 * backend must perform the 32-bit destination write with correct zero extension.
 * It assumes flat segment bases; its 16 registers are in x86 architectural
 * order (AX, CX, DX, BX, SP, BP, SI, DI, R8 through R15). The caller must
 * validate segment state and translate the resulting linear address. Failure
 * does not establish whether the instruction could access the LAPIC.
 */
#define POUF_LAPIC_FORWARD 0
#define POUF_LAPIC_SUPPRESS_ICR 1
#define POUF_LAPIC_MASK_LVT 1
typedef struct PoufLAPICDecision {
    uint32_t action;
    uint32_t value;
    uint32_t flags;
} PoufLAPICDecision;

#endif
