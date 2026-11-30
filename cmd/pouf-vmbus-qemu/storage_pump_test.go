// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual native pump body with deterministic QEMU ring faults.
// The separate header compile check verifies the real QEMU API. This harness
// tests ordering and retry policy, not real shared-memory/interrupt behavior.
func TestQEMUStoragePump(t *testing.T) {
	cc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc not installed")
	}
	raw, err := os.ReadFile("../../contrib/qemu/pouf-storvsp.c")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	start := strings.Index(source, "static void stor_tick(void *opaque)")
	if start < 0 {
		t.Fatal("missing native pump")
	}
	end := strings.Index(source[start:], "\nstatic void stor_notify")
	if end < 0 {
		t.Fatal("missing native pump")
	}
	dmaStart := strings.Index(source, "static bool stor_validate_dma(VMBusChanReq *req)")
	if dmaStart < 0 {
		t.Fatal("missing DMA validation")
	}
	dmaEnd := strings.Index(source[dmaStart:], "\nstatic int stor_dma(")
	if dmaEnd < 0 {
		t.Fatal("missing DMA validation end")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "pump.c")
	program := filepath.Join(dir, "pump")
	if err := os.WriteFile(file, []byte(pumpPrefix+source[dmaStart:dmaStart+dmaEnd]+source[start:start+end]+pumpMain), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, cc, "-std=c11", "-Wall", "-Wextra", "-Werror", file, "-o", program).CombinedOutput(); err != nil {
		t.Fatalf("compile pump harness: %v %s", err, out)
	}
	if out, err := exec.CommandContext(ctx, program).CombinedOutput(); err != nil {
		t.Fatalf("pump ordering: %v %s", err, out)
	} else {
		t.Log(string(out))
	}
}

const pumpPrefix = `
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#define STOR_PACKET 64
#define STOR_MAX_TRANSFER (128*1024)
#define STOR_MAX_SG 33
#define VMBUS_PACKET_DATA_INBAND 6
#define VMBUS_PACKET_DATA_USING_GPA_DIRECT 9
#define QEMU_CLOCK_VIRTUAL 0
#define SCALE_MS 1000000
typedef struct { int open; } VMBusChannel;
typedef uint64_t hwaddr;
typedef struct { uint64_t base,len; } SG;
typedef struct { SG sg[33]; int nsg; uint64_t size; void *as; } QEMUSGList;
typedef struct { bool readonly; int type; } MemoryRegion;
#define MEMTXATTRS_UNSPECIFIED 0
static int dma_invalid;
static void rcu_read_lock(void) {}
static void rcu_read_unlock(void) {}
static MemoryRegion *address_space_translate(void *as,hwaddr addr,hwaddr *xlat,
 hwaddr *len,bool write,int attrs) {
 (void)as;(void)write;(void)attrs;*xlat=addr;
 static MemoryRegion m;
 m.readonly=dma_invalid;m.type=0;
 if(addr>=0x4000 && addr<0x5000)m.type=1; /* MMIO */
 if(addr>=0x8000 && addr<0x9000)m.type=2; /* ROM */
 if(addr>=0xc000 && addr<0xd000)m.type=3; /* RAM device */
 if(addr<0x4000 && *len>0x4000-addr)*len=0x4000-addr;
 return &m;
}
static bool memory_region_is_ram(MemoryRegion *m) {return m->type!=1;}
static bool memory_region_is_rom(MemoryRegion *m) {return m->type==2;}
static bool memory_region_is_romd(MemoryRegion *m) {(void)m;return false;}
static bool memory_region_is_ram_device(MemoryRegion *m) {return m->type==3;}
typedef struct {
 int msglen, need_comp, pkt_type;
 QEMUSGList sgl;
 uint8_t *msg;
} VMBusChanReq;
typedef struct {
 bool busy,failed;
 uint64_t handle;
 void *timer;
 VMBusChannel chan;
} PoufStor;
static int queued,full,send_error,reserve_error,receive_error;
static int executed,popped,sent,freed;
static uint8_t packet[64];
static VMBusChannel *stor_channel(PoufStor *s) { return &s->chan; }
static bool vmbus_channel_is_open(VMBusChannel *c) {return c->open;}
static int vmbus_channel_recv_start(VMBusChannel *c) {(void)c;return receive_error ? -EIO : 0;}
static VMBusChanReq *vmbus_channel_recv_peek(VMBusChannel *c,size_t n) {
 (void)c;(void)n;
 if(!queued)return NULL;
 VMBusChanReq *r=calloc(1,sizeof(*r));
 r->msglen=64;r->need_comp=true;r->pkt_type=9;r->msg=packet;r->sgl.size=512;
 r->sgl.nsg=1;r->sgl.sg[0]=(SG){0x1000,512};
 return r;
}
static int vmbus_channel_recv_done(VMBusChannel *c) {(void)c;return 0;}
static void vmbus_free_req(VMBusChanReq *r) {free(r);freed++;}
static int vmbus_channel_reserve(VMBusChannel *c,int d,int n) {
 (void)c;assert(d==0 && n==64);
 if(reserve_error)return -EFAULT;
 return full ? -ENOSPC : 0;
}
static int PoufStorProcess(uint64_t h,void *r,uint8_t *p,int n,size_t dma,
 uint8_t *out,size_t outsize,char *error,size_t errcap) {
 (void)r;(void)p;(void)out;(void)error;(void)errcap;
 assert(h==1 && n==64 && dma==512 && outsize==64 && !full && !reserve_error);
 executed++;return 0;
}
static void vmbus_channel_recv_pop(VMBusChannel *c) {
 (void)c;assert(queued>0);queued--;popped++;
}
static int vmbus_channel_send_completion(VMBusChanReq *r,uint8_t *p,size_t n) {
 (void)r;(void)p;assert(n==64);sent++;
 return send_error ? -EFAULT : 0;
}
static int64_t qemu_clock_get_ns(int clock) {(void)clock;return 0;}
static void timer_mod(void *timer,int64_t at) {(void)timer;(void)at;}
static void stor_fail(PoufStor *s,const char *error) {(void)error;s->failed=true;}
`
const pumpMain = `
int main(void) {
 VMBusChanReq req={0};
 assert(stor_validate_dma(&req)); /* control request */
 req.sgl.nsg=1;req.sgl.size=512;req.sgl.sg[0]=(SG){0x1000,512};
 assert(stor_validate_dma(&req));
 req.sgl.sg[0].base=0x4000;assert(!stor_validate_dma(&req));
 req.sgl.sg[0].base=0x8000;assert(!stor_validate_dma(&req));
 req.sgl.sg[0].base=0xc000;assert(!stor_validate_dma(&req));
 req.sgl.sg[0].base=0x3f00;assert(!stor_validate_dma(&req)); /* RAM -> MMIO */
 req.sgl.sg[0].base=UINT64_MAX-1;assert(!stor_validate_dma(&req));
 req.sgl.sg[0]=(SG){0x1000,512};req.sgl.nsg=2;req.sgl.size=1024;
 req.sgl.sg[1]=(SG){0x1100,512};assert(!stor_validate_dma(&req)); /* overlap */
 req.sgl.sg[1].base=0x2000;assert(stor_validate_dma(&req));
 req.sgl.size=1023;assert(!stor_validate_dma(&req));
 req.sgl.size=STOR_MAX_TRANSFER+1;assert(!stor_validate_dma(&req));
 req.sgl.size=0;req.sgl.nsg=34;assert(!stor_validate_dma(&req));
 PoufStor s={.handle=1,.chan={.open=1}};
 queued=1;full=1;
 stor_tick(&s);stor_tick(&s);
 assert(!s.failed && !executed && !popped && !sent && queued==1 && freed==2);
 full=0;stor_tick(&s);stor_tick(&s);
 assert(!s.failed && executed==1 && popped==1 && sent==1 && queued==0);
 queued=1;send_error=1;
 stor_tick(&s);
 assert(s.failed && executed==2 && popped==2 && sent==2);
 stor_tick(&s);assert(executed==2); /* Never retry an uncertain disk completion. */
 s.failed=false;send_error=0;queued=1;reserve_error=1;
 stor_tick(&s);
 assert(s.failed && executed==2 && queued==1);
 s.failed=false;reserve_error=0;dma_invalid=1;
 stor_tick(&s);
 assert(s.failed && executed==2 && queued==1);
 s.failed=false;dma_invalid=0;receive_error=1;
 stor_tick(&s);assert(s.failed && executed==2);
 s.failed=false;receive_error=0;queued=20;
 int before=executed;
 stor_tick(&s);assert(executed-before==16 && queued==4 && !s.busy);
 stor_tick(&s);assert(queued==0 && executed-before==20);
 s.busy=true;queued=1;stor_tick(&s);assert(queued==1);
 puts("Native StorVSP pump: full-ring retention, exactly-once writes, fatal publication, DMA rejection, bounded dispatch passed");
 return 0;
}
`
