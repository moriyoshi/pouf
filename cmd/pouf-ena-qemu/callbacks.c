/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "pouf_ena.h"
#include <stdlib.h>

PoufENACallbacks *pouf_ena_callbacks_copy(const PoufENACallbacks *cb)
{
    if (!cb || !cb->read || !cb->write || !cb->send || !cb->irq) {
        return NULL;
    }
    PoufENACallbacks *copy = malloc(sizeof(*copy));
    if (copy) {
        *copy = *cb;
    }
    return copy;
}
void pouf_ena_callbacks_free(PoufENACallbacks *cb) { free(cb); }
int pouf_ena_read(PoufENACallbacks *cb, uint64_t a, void *p, size_t n)
{ return cb->read(cb->opaque, a, p, n); }
int pouf_ena_write(PoufENACallbacks *cb, uint64_t a, const void *p, size_t n)
{ return cb->write(cb->opaque, a, p, n); }
int pouf_ena_send(PoufENACallbacks *cb, const void *p, size_t n)
{ return cb->send(cb->opaque, p, n); }
void pouf_ena_irq(PoufENACallbacks *cb, uint16_t vector)
{ cb->irq(cb->opaque, vector); }
