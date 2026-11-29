/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef POUF_HYPERV_TCG_H
#define POUF_HYPERV_TCG_H

#include "cpu.h"

struct hyperv_post_message_input;
/*
 * PostMessage handlers receive a host copy of the guest input that has
 * already passed the reserved-field, connection-ID and payload-size checks.
 * A NULL handler removes the connection. The BQL must be held.
 */
typedef uint16_t (*PoufHvMsgHandler)(const struct hyperv_post_message_input *msg,
                                      void *opaque);

#if defined(CONFIG_POUF_HYPERV_TCG) && !defined(CONFIG_USER_ONLY)
bool pouf_hv_enabled(CPUX86State *env);
bool pouf_hv_cpuid(CPUX86State *env, uint32_t leaf,
                     uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d);
bool pouf_hv_read_msr(CPUX86State *env, uint32_t reg, uint64_t *value);
bool pouf_hv_write_msr(CPUX86State *env, uint32_t reg, uint64_t value);
bool pouf_hv_realize(X86CPU *cpu, Error **errp);
void pouf_hv_unrealize(X86CPU *cpu);
void pouf_hv_reset(X86CPU *cpu);
int pouf_hv_inject(CPUX86State *env, unsigned sint);
int pouf_hv_set_msg_handler(uint32_t conn_id, PoufHvMsgHandler handler,
                             void *opaque);
#else
static inline bool pouf_hv_enabled(CPUX86State *env) { return false; }
static inline int pouf_hv_inject(CPUX86State *env, unsigned sint) { return -ENOSYS; }
static inline int pouf_hv_set_msg_handler(uint32_t conn_id, PoufHvMsgHandler handler,
                                           void *opaque) { return -ENOSYS; }
#endif
#endif
