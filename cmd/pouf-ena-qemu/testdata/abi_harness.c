#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "pouf_ena.h"
#include "libpouf_ena.h"

typedef struct {
    uint8_t ram[0x9000];
    unsigned sends, irqs, reject_sends;
    uint16_t vector;
    uint64_t fail_address;
    char frame[64];
} Fixture;

static int read_guest(void *opaque, uint64_t addr, void *out, size_t len)
{
    Fixture *f=opaque;
    if (addr > sizeof(f->ram) || len > sizeof(f->ram)-addr) return -1;
    memcpy(out, f->ram+addr, len);
    return 0;
}
static int write_guest(void *opaque, uint64_t addr, const void *data, size_t len)
{
    Fixture *f=opaque;
    if (f->fail_address && addr==f->fail_address) return -1;
    if (addr > sizeof(f->ram) || len > sizeof(f->ram)-addr) return -1;
    memcpy(f->ram+addr, data, len);
    return 0;
}
static int send_packet(void *opaque, const void *data, size_t len)
{
    Fixture *f=opaque;
    if (f->reject_sends) { f->reject_sends--; return -1; }
    if (len>=sizeof(f->frame)) return -1;
    memcpy(f->frame,data,len);
    f->frame[len]=0;
    f->sends++;
    return 0;
}
static void interrupt(void *opaque, uint16_t vector)
{
    Fixture *f=opaque;
    f->irqs++;
    f->vector=vector;
}
static void put16(uint8_t *p, uint16_t v) { p[0]=v; p[1]=v>>8; }
static void put32(uint8_t *p, uint32_t v)
{ p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static void wr(uint64_t h, uint32_t offset, uint32_t value)
{ assert(PoufENAWrite32(h,offset,value)==0); }

int main(void)
{
    PoufLAPICDecision decision;
    assert(PoufNitroLAPICHandoff(NULL) == -1);
    assert(PoufNitroLAPICHandoff(&decision) == 0);
    assert(decision.action == POUF_LAPIC_FORWARD && decision.value == 0xff && decision.flags == POUF_LAPIC_MASK_LVT);
    assert(PoufNitroLAPICWrite(1, 0x360, 0x400, 0xff, &decision) == 0);
    assert(decision.action == POUF_LAPIC_FORWARD && decision.value == 0x10400);
    assert(PoufNitroLAPICWrite(1, 0x300, 0x1609, 0xff, &decision) == 0);
    assert(decision.action == POUF_LAPIC_SUPPRESS_ICR && decision.value == 0x609);
    assert(PoufNitroLAPICWrite(1, 0x300, 0x609, 0x1ff, &decision) == 0 && decision.action == POUF_LAPIC_FORWARD);
    assert(PoufNitroLAPICWrite(2, 0x300, 0x609, 0xff, &decision) == -1);
    assert(PoufNitroLAPICAcceptFixed(1, 0xff) == 0 && PoufNitroLAPICAcceptFixed(1, 0x1ff) == 1);
    assert(PoufNitroLAPICAcceptFixed(0, 0xff) == 1 && PoufNitroLAPICAcceptFixed(2, 0xff) == -1);
    uint8_t store_code[] = {0x89, 0x54, 0x4d, 0x00}; /* edx -> [ebp + ecx*2] */
    uint64_t registers[16] = {0}, address = 0;
    uint32_t store_value = 0;
    registers[1] = 0x180; registers[2] = 0x609; registers[5] = 0xfee00000;
    assert(PoufNitroLAPICStore(store_code, sizeof store_code, 32, registers, 0x1000, &address, &store_value) == 0);
    assert(address == 0xfee00300 && store_value == 0x609);
    assert(PoufNitroLAPICStore(NULL, sizeof store_code, 32, registers, 0x1000, &address, &store_value) == -1);
    assert(PoufNitroLAPICStore(store_code, sizeof store_code, 32, NULL, 0x1000, &address, &store_value) == -1);
    assert(PoufNitroLAPICStore(store_code, sizeof store_code, 16, registers, 0x1000, &address, &store_value) == -1);
    uint8_t load_code[] = {0x8b, 0x85, 0x00, 0x03, 0x00, 0x00};
    uint32_t destination = 99;
    assert(PoufNitroLAPICLoad(load_code, sizeof load_code, 32, registers, 0x1000, &address, &destination) == 0);
    assert(address == 0xfee00300 && destination == 0);
    assert(PoufNitroLAPICLoad(NULL, sizeof load_code, 32, registers, 0x1000, &address, &destination) == -1);
    assert(PoufNitroLAPICLoad(load_code, sizeof load_code, 32, registers, 0x1000, &address, NULL) == -1);
    assert(PoufNitroLAPICLoad(store_code, sizeof store_code, 32, registers, 0x1000, &address, &destination) == -1);
    Fixture f={0};
    static uint8_t oversized[65536];
    uint8_t mac[6]={2,0,0,0,0,7};
    PoufENACallbacks cb={&f,read_guest,write_guest,send_packet,interrupt};
    PoufENACallbacks invalid=cb;
    invalid.read=NULL;
    assert(PoufENACreate(&invalid,mac,2)==0);
    assert(PoufENACreate(&cb,mac,1)==0);
    assert(PoufENACreate(&cb,NULL,2)==0);
    uint8_t multicast[6]={1,0,0,0,0,0};
    assert(PoufENACreate(&cb,multicast,2)==0);
    assert(PoufENADoorbellQueue(0x1000)==0 && PoufENADoorbellQueue(0x103c)==15);
    assert(PoufENADoorbellQueue(0x1040)==-1 && PoufENADoorbellQueue(0x1002)==-1);
    assert(PoufENADoorbellQueue(0x2c)==-1);
    uint64_t h=PoufENACreate(&cb,mac,2);
    uint32_t value=0;
    assert(h && PoufENARead32(h,0x58,&value)==0 && (value&1));
    assert(PoufENARead32(h,0x58,NULL)==-1);
    int invalid_accepted=1;
    assert(PoufENAReceive(h,0,NULL,5,&invalid_accepted)==-1 && invalid_accepted==0);
    assert(PoufENAReceive(h,0,"x",1,NULL)==-1);
    uint16_t selected=99;
    assert(PoufENAReceiveAuto(h,oversized,sizeof(oversized),&selected,&invalid_accepted)==-1 && invalid_accepted==0);
    wr(h,0x10,0x1000); wr(h,0x20,0x2000);
    wr(h,0x18,(64u<<16)|8); wr(h,0x28,(64u<<16)|8);
    uint8_t *cq=f.ram+0x1000;
    cq[2]=3; cq[3]=1; cq[4]=0x20; cq[5]=2;
    put16(cq+6,2); put32(cq+8,1); put32(cq+12,0x5000);
    wr(h,0x2c,1);
    assert(f.ram[0x2002]==0 && f.ram[0x2003]==1);
    uint8_t *sq=f.ram+0x1040;
    sq[2]=1; sq[3]=1; sq[4]=0x20; sq[6]=1; sq[7]=1;
    put16(sq+10,2); put32(sq+12,0x4000);
    wr(h,0x2c,2);
    assert(f.ram[0x2042]==0);
    uint8_t *tx=f.ram+0x4000;
    put32(tx,14|(1u<<24)|(1u<<26)|(1u<<27)|(1u<<28));
    put32(tx+4,19u<<22); put32(tx+8,0x6000);
    memcpy(f.ram+0x6000,"frame-ethernet",14);
    wr(h,0x2000,1u<<30);
    f.fail_address=0x5003;
    assert(PoufENAWrite32(h,0x1000,1)==-2);
    assert(f.sends==1 && strcmp(f.frame,"frame-ethernet")==0 && f.irqs==0);
    assert(PoufENAPumpCompletions(h)==-2 && f.sends==1);
    assert(PoufENAPumpTX(h)==-2 && f.sends==1);
    f.fail_address=0;
    assert(PoufENAPumpCompletions(h)==0);
    assert(f.sends==1 && f.irqs==1 && f.vector==1);
    assert(f.ram[0x5000]==19 && f.ram[0x5003]==1);

    uint8_t *rcq=f.ram+0x1080;
    rcq[2]=3; rcq[3]=1; rcq[4]=0x20; rcq[5]=4;
    put16(rcq+6,2); put32(rcq+8,1); put32(rcq+12,0x8000);
    wr(h,0x2c,3);
    assert(f.ram[0x2082]==0 && f.ram[0x2088]==1);
    uint8_t *rsq=f.ram+0x10c0;
    rsq[2]=1; rsq[3]=1; rsq[4]=0x40; rsq[6]=1; rsq[7]=1;
    put16(rsq+8,1); put16(rsq+10,2); put32(rsq+12,0x7000);
    wr(h,0x2c,4);
    assert(f.ram[0x20c2]==0 && f.ram[0x20c8]==1);
    int accepted=-1;
    assert(PoufENAReceiveAuto(h,oversized,sizeof(oversized),&selected,&accepted)==0 && accepted==1);
    accepted=-1;
    assert(PoufENAReceive(h,1,oversized,sizeof(oversized),&accepted)==0 && accepted==1);
    uint8_t *stats=f.ram+0x1100;
    stats[2]=11; stats[3]=1;
    wr(h,0x2c,5);
    assert(f.ram[0x2102]==0 && f.ram[0x2128]==2);
    uint8_t *rx=f.ram+0x7000;
    put16(rx,64); rx[3]=0x1d; put16(rx+4,37); put32(rx+8,0x3000);
    wr(h,0x1004,1); wr(h,0x2004,1u<<30);
    f.fail_address=0x8003;
    accepted=-1;
    assert(PoufENAReceive(h,1,"packet",6,&accepted)==-1 && accepted==1);
    assert(memcmp(f.ram+0x3000,"packet",6)==0 && f.irqs==1);
    accepted=-1;
    assert(PoufENAReceive(h,1,"again",5,&accepted)==-1 && accepted==0);
    tx += 16;
    put32(tx,14|(1u<<24)|(1u<<26)|(1u<<27)|(1u<<28));
    put32(tx+4,20u<<22); put32(tx+8,0x6000);
    f.reject_sends=2;
    assert(PoufENAWrite32(h,0x1000,2)==-3);
    assert(PoufENAPumpCompletions(h)==-2);
    assert(PoufENAPumpTX(h)==-3 && f.sends==1);
    assert(PoufENAPumpTX(h)==0 && f.sends==2);
    assert(strcmp(f.frame,"frame-ethernet")==0 && f.ram[0x5008]==20);
    f.fail_address=0;
    assert(PoufENAPumpCompletions(h)==0);
    assert(f.ram[0x8004]==6 && f.ram[0x8006]==37 && f.irqs==2);
    assert(PoufENAPumpTX(h)==0);
    assert(PoufENAPumpTX(h)==0 && f.sends==2);
    assert(PoufENAReset(h)==0);
    assert(PoufENAWrite32(h,0x1000,1)==-1);
    assert(PoufENADestroy(h)==0);
    assert(PoufENARead32(h,0x58,&value)==-1);
    assert(PoufENADestroy(h)==-1);
    assert(PoufENAPumpTX(h)==-1);
    puts("ENA C ABI admin, TX/RX, DMA retry and interrupt passed");
    return 0;
}
