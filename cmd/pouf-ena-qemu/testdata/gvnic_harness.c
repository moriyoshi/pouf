#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "pouf_ena.h"
#include "libpouf_ena.h"

typedef struct {
    uint8_t ram[0xc000];
    unsigned sends, irqs;
    unsigned reject_send, rejected;
    uint16_t vector;
    uint64_t fail_address;
    char frame[64];
} Fixture;

static int read_guest(void *opaque, uint64_t addr, void *out, size_t len)
{
    Fixture *f = opaque;
    if (addr > sizeof(f->ram) || len > sizeof(f->ram)-addr) return -1;
    memcpy(out, f->ram+addr, len);
    return 0;
}
static int write_guest(void *opaque, uint64_t addr, const void *data, size_t len)
{
    Fixture *f = opaque;
    if (addr == f->fail_address || addr > sizeof(f->ram) || len > sizeof(f->ram)-addr) return -1;
    memcpy(f->ram+addr, data, len);
    return 0;
}
static int send_packet(void *opaque, const void *data, size_t len)
{
    Fixture *f = opaque;
    if (f->reject_send) { f->rejected++; return -1; }
    if (len >= sizeof(f->frame)) return -1;
    memcpy(f->frame, data, len);
    f->frame[len] = 0;
    f->sends++;
    return 0;
}
static void interrupt(void *opaque, uint16_t vector)
{
    Fixture *f = opaque;
    f->irqs++;
    f->vector = vector;
}
static void be16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v; }
static void be32(uint8_t *p, uint32_t v)
{ p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static void be64(uint8_t *p, uint64_t v) { be32(p, v >> 32); be32(p+4, v); }
static void command(Fixture *f, uint64_t handle, unsigned index)
{
    assert(PoufGVEWrite(handle, 0x14, 4, index+1) == 0);
    assert(f->ram[0x1004+index*64] == 0 && f->ram[0x1007+index*64] == 1);
}

int main(void)
{
    Fixture f = {0};
    static uint8_t oversized[65536];
    uint8_t mac[6] = {2,0,0,0,0,7};
    PoufENACallbacks cb = {&f, read_guest, write_guest, send_packet, interrupt};
    assert(PoufGVECreate(&cb, mac, 2) == 0);
    uint64_t h = PoufGVECreate(&cb, mac, 3);
    uint32_t value = 0;
    assert(h && PoufGVERead(h, 0, 4, &value) == 0 && (value & 4));
    /* A link change before the guest configures resources has no vector yet,
     * but the status register must retain the down state. */
    assert(PoufGVESetLink(h, 0) == 0 && f.irqs == 0);
    assert(PoufGVERead(h, 0, 4, &value) == 0 && !(value & 4));
    assert(PoufGVEWrite(h, 0x10, 4, 1) == 0);
    assert(PoufGVERead(h, 0x1f, 4, &value) == -1);
    be64(f.ram+0x4000, 0x9000);
    be64(f.ram+0x4008, 0xa000);
    for (unsigned i = 0; i < 2; i++) {
        uint8_t *c = f.ram+0x1000+i*64;
        be32(c, 3); be32(c+8, i+1); be32(c+12, 1); be64(c+16, 0x4000+i*8);
        command(&f, h, i);
    }
    uint8_t *c = f.ram+0x1080;
    be32(c, 2); be64(c+8, 0x2000); be64(c+16, 0x3000);
    be32(c+24, 2); be32(c+28, 2); be32(c+32, 64); be32(c+36, 1); c[40] = 2;
    command(&f, h, 2);
    assert(PoufGVESetLink(h, 1) == 0 && f.irqs == 1 && f.vector == 0);
    assert(PoufGVERead(h, 0, 4, &value) == 0 && (value & 4));
    f.irqs = 0;
    c = f.ram+0x10c0;
    be32(c, 5); be64(c+16, 0x5000); be64(c+24, 0x6000);
    be32(c+32, 1); be16(c+48, 4);
    command(&f, h, 3);
    c = f.ram+0x1100;
    be32(c, 6); be32(c+20, 1); be64(c+24, 0x7000); be64(c+32, 0x8000);
    be64(c+40, 0x8400); be32(c+48, 2); be16(c+52, 4); be16(c+54, 2048);
    command(&f, h, 4);
    assert(PoufGVEDoorbell(h, 0, 0xa0000000) == 0);
    assert(PoufGVEDoorbell(h, 1, 0xa0000000) == 0);
    assert(PoufGVEDoorbell(h, 3, 1) == 0);
    int accepted = 0;
    assert(PoufGVEReceive(h, oversized, sizeof(oversized), &accepted) == 0 && accepted == 1);
    c = f.ram+0x1140;
    be32(c, 12); be64(c+8, 200); be64(c+16, 0xb000); be64(c+24, 1000);
    command(&f, h, 5);
    assert(PoufGVERefreshStats(h) == 0 && f.ram[0xb0b7] == 1);
    uint8_t *tx = f.ram+0x6000;
    tx[3] = 1; be16(tx+4, 5); be16(tx+6, 5);
    memcpy(f.ram+0x9000, "frame", 5);
    f.fail_address = 0x2000;
    assert(PoufGVEDoorbell(h, 2, 1) == -2);
    assert(f.sends == 1 && strcmp(f.frame, "frame") == 0 && f.irqs == 0);
    f.fail_address = 0;
    assert(PoufGVEPumpTX(h) == 0 && f.sends == 1 && f.irqs == 1 && f.vector == 1);
    /* A rejected send must remain queued for the host pump, without a new
     * guest doorbell, and a later successful pump must send it exactly once. */
    uint8_t *tx2 = f.ram+0x6010;
    tx2[3] = 1; be16(tx2+4, 6); be16(tx2+6, 6); be64(tx2+8, 64);
    memcpy(f.ram+0x9040, "second", 6);
    f.reject_send = 1;
    assert(PoufGVEDoorbell(h, 2, 2) == -3 && f.rejected == 1 && f.sends == 1);
    assert(f.ram[0x2003] == 1);
    assert(PoufGVEPumpTX(h) == -3 && f.rejected == 2 && f.sends == 1);
    f.reject_send = 0;
    assert(PoufGVEPumpTX(h) == 0 && f.sends == 2 && strcmp(f.frame, "second") == 0);
    assert(f.ram[0x2003] == 2);
    assert(PoufGVEPumpTX(h) == 0 && f.sends == 2);
    f.fail_address = 0x803c;
    accepted = 0;
    assert(PoufGVEReceive(h, "frame", 5, &accepted) == -1 && accepted == 1);
    assert(f.irqs == 1 && memcmp(f.ram+0xa002, "frame", 5) == 0);
    f.fail_address = 0;
    assert(PoufGVERetryRX(h) == 0 && f.irqs == 2 && f.vector == 2);
    assert(f.ram[0x803d] == 7 && f.ram[0x803f] == 1);
    assert(PoufGVESetLink(h, 0) == 0);
    assert(PoufGVERead(h, 0, 4, &value) == 0 && !(value & 4));
    assert(f.irqs == 3 && f.vector == 0);
    assert(PoufGVESetLink(h, 0) == 0 && f.irqs == 3);
    assert(PoufGVESetLink(h, 1) == 0 && f.irqs == 4 && f.vector == 0);
    assert(PoufGVEReset(h) == 0 && PoufGVEDoorbell(h, 2, 1) == -1);
    assert(PoufGVESetLink(h, 0) == 0 && f.irqs == 4);
    assert(PoufGVEDestroy(h) == 0 && PoufGVEDestroy(h) == -1);
    puts("gVNIC C ABI admin, TX/RX, DMA retry and interrupts passed");
    return 0;
}
