// Standalone test of the diagnostic plugin's nonblocking framed socket bridge.
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
static int mock_worker_pump(int force);
#define POUF_WORKER_PUMP_STEP mock_worker_pump
#include "tcg_plugin_vmbus_probe.c"

static int probe_begins, probe_polls, probe_complete_log, probe_fail, pm_poweroff_log;
static int secondary_msr_reads;
static uint32_t secondary_msr_read_reg;
static int secondary_msr_writes;
static uint64_t secondary_msr_value;
static uint32_t secondary_msr_reg;
static jmp_buf pm_pc_jump;
static uint64_t expected_next_pc = 0x1234;
static int secondary_cpuid_calls;
static int secondary_hypercall_calls, secondary_hypercall_fail;
static int failure_output_calls;
static char failure_output[1024];
void qemu_plugin_outs(const char *text) {
    if (strcmp(text, "pouf KVP set and delete acknowledged\n") == 0) probe_complete_log++;
    if (strcmp(text, "pouf Hyper-V PM S5 requested\n") == 0) pm_poweroff_log++;
    if (strncmp(text, "pouf VMBus probe failed:", 24) == 0) {
        failure_output_calls++;
        snprintf(failure_output, sizeof failure_output, "%s", text);
    }
}
GByteArray *g_byte_array_new(void) { GByteArray *a = calloc(1, sizeof *a); assert(a); a->data = calloc(4096, 1); assert(a->data); return a; }
GByteArray *g_byte_array_append(GByteArray *a, const uint8_t *data, unsigned int len) { assert(len <= 4096); memcpy(a->data, data, len); a->len = len; return a; }
void g_byte_array_unref(GByteArray *a) { free(a->data); free(a); }
uint8_t *g_byte_array_free(GByteArray *a, int free_data) { uint8_t *p = a->data; free(a); if (free_data) { free(p); return NULL; } return p; }
void g_free(void *p) { free(p); }
_Alignas(4) static uint8_t guest_ram[0x7000];
static uint64_t last_msi_address;
static uint64_t fail_write_address;
static int fail_write_count;
static int fail_write_partial;
static int short_read;
static uint8_t last_msi_vector, current_irq_vector;
static _Atomic int eoi_count;
static _Atomic int publication_callback_started, publication_callback_done;
static void *mediated_reservation_worker(void *unused) {
    (void)unused;
    uint8_t data[4] = {1, 2, 3, 4};
    on_worker_thread = 1;
    return (void *)(intptr_t)write_ram(NULL, 0x1800, data, sizeof data);
}

static void *publication_interrupt(void *unused) {
    (void)unused;
    atomic_store(&publication_callback_started, 1);
    on_interrupt(0, 1, 0, 0, NULL);
    atomic_store(&publication_callback_done, 1);
    return NULL;
}
static int high_alias_translation, marker_transition_during_translation;
int qemu_plugin_read_memory_hwaddr(uint64_t address, GByteArray *a, size_t size) {
    if (address >= 0xfee00100 && address <= 0xfee00170 && size == 4) {
        unsigned bank = (unsigned)((address - 0xfee00100) / 16);
        uint32_t bits = bank == current_irq_vector / 32 ? UINT32_C(1) << (current_irq_vector % 32) : 0;
        for (unsigned i = 0; i < 4; i++) a->data[i] = (uint8_t)(bits >> (8*i));
        a->len = short_read ? 3 : 4; return 0;
    }
    if (address > sizeof guest_ram || size > sizeof guest_ram - address || size > 4096) return -1;
    memcpy(a->data, guest_ram + address, size); a->len = (unsigned int)(short_read && size ? size - 1 : size); return 0;
}
int qemu_plugin_write_memory_hwaddr(uint64_t address, GByteArray *a) {
    if (fail_write_count && address == fail_write_address) {
        fail_write_count--;
        if (fail_write_partial) {
            assert(address <= sizeof guest_ram && a->len <= sizeof guest_ram - address);
            size_t partial = a->len < 256 ? a->len : 256;
            memcpy(guest_ram + address, a->data, partial);
        }
        return -1;
    }
    if (address == 0xfee00000 || address == 0xfee01000) {
        assert(a->len == 4); last_msi_address = address; last_msi_vector = a->data[0]; return 0;
    }
    if (address == 0xfee000b0) { eoi_count++; return 0; }
    if (address > sizeof guest_ram || a->len > sizeof guest_ram - address) return -1;
    memcpy(guest_ram + address, a->data, a->len); return 0;
}
int qemu_plugin_read_register(void *handle, GByteArray *a) { memcpy(a->data, handle, 8); a->len = 8; return 1; }
int qemu_plugin_write_register(void *handle, GByteArray *a) { assert(a->len == 8); memcpy(handle, a->data, 8); return 1; }
int qemu_plugin_translate_vaddr(uint64_t address, uint64_t *physical) {
    *physical = high_alias_translation && high_x86_address(address)
        ? address & UINT64_C(0x1fffff) : address;
    if (marker_transition_during_translation) {
        marker_transition_during_translation = 0;
        // Model a completed move away and back after translation began.
        uint64_t original = atomic_load(&hypercall_page);
        atomic_store(&hypercall_page, original + 0x1000);
        atomic_fetch_add(&hypercall_overlay_epoch, 1);
        marker_valid = secondary.marker_valid = 0;
        atomic_store(&hypercall_page, original);
        atomic_fetch_add(&hypercall_overlay_epoch, 1);
    }
    return 1;
}
void qemu_plugin_set_pc(uint64_t next) { assert(next == expected_next_pc); longjmp(pm_pc_jump, 1); }
int PoufPartitionX64CPUID(uint64_t handle, uint64_t generation, uint32_t vp, uint32_t leaf,
        uint32_t *out, char *error, size_t error_capacity) {
    (void)error; (void)error_capacity;
    assert(handle == 123 && generation == 1 && vp == 1 && leaf == 0x40000003);
    secondary_cpuid_calls++;
    out[0] = 0x66; out[1] = 0x30; out[2] = out[3] = 0;
    return 0;
}
int PoufPartitionExecuteX86Registers(uint64_t handle, uint64_t generation, uint32_t vp,
        uint32_t protected_mode, uint32_t cpl, uint32_t long_mode, uint64_t *regs,
        char *error, size_t error_capacity) {
    (void)error; (void)error_capacity;
    assert(handle == 123 && generation == 1 && vp == 1 && protected_mode == 1 && cpl == 0 && long_mode == 1);
    assert(regs[2] == 0x1005d && regs[3] == 0x1001);
    secondary_hypercall_calls++;
    regs[0] = 0;
    return secondary_hypercall_fail ? -1 : 0;
}
int PoufPartitionReadMSR(uint64_t handle, uint64_t generation, uint32_t vp, uint32_t reg,
        uint64_t *out, char *error, size_t error_capacity) {
    (void)error; (void)error_capacity;
    assert(handle == 123 && generation == 1 && vp == 1);
    assert(reg == 0x40000020 || (reg >= 0x40000000 && reg <= 0x40000002) || reg == 0x40000073 || reg == 0x40000080 || reg == 0x400000b1);
    secondary_msr_reads++;
    secondary_msr_read_reg = reg;
    *out = reg == 0x40000020 ? UINT64_C(0x123456789abcdef0) : 1;
    return 0;
}
int PoufPartitionWriteMSR(uint64_t handle, uint64_t generation, uint32_t vp, uint32_t reg,
        uint64_t value, char *error, size_t error_capacity) {
    (void)error; (void)error_capacity;
    assert(handle == 123 && generation == 1 && vp == 1);
    secondary_msr_writes++; secondary_msr_reg = reg; secondary_msr_value = value;
    return 0;
}
int PoufPartitionKVPBegin(uint64_t handle, uint64_t generation, uint32_t operation,
        char *key, size_t key_size, char *value, size_t value_size,
        uint64_t *token, char *error, size_t error_capacity) {
    (void)error; (void)error_capacity;
    assert(handle == 123 && generation == 1 && key_size == 9 && !memcmp(key, "test-key!", 9));
    assert(operation == (probe_begins == 0 ? POUF_KVP_SET : POUF_KVP_DELETE));
    if (operation == POUF_KVP_SET) assert(value_size == 5 && !memcmp(value, "value", 5));
    else assert(!value && value_size == 0);
    *token = ++probe_begins;
    return 0;
}
int PoufPartitionKVPPoll(uint64_t handle, uint64_t token, uint32_t *complete, char *error, size_t error_capacity) {
    assert(handle == 123 && token == (uint64_t)probe_begins);
    if (probe_fail) {
        snprintf(error, error_capacity, "mock guest rejected KVP");
        return -1;
    }
    *complete = ++probe_polls % 2 == 0;
    return 0;
}

static void drain_test_frames(int fd, size_t *total) {
    uint8_t data[8192];
    ssize_t count;
    while ((count = recv(fd, data, sizeof data, 0)) > 0) {
        for (ssize_t i = 0; i < count; i++) {
            size_t offset = (*total + (size_t)i) % 64;
            uint8_t expected = offset < 3 ? 0 : offset == 3 ? 60 : 0x5a;
            assert(data[i] == expected);
        }
        *total += (size_t)count;
    }
    assert(count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

enum { CLOCK_THREADS = 4, CLOCK_READS = 4000 };
static uint64_t clock_samples[CLOCK_THREADS * CLOCK_READS];

static void *shared_ram_io_worker(void *unused) {
    (void)unused;
    uint8_t bytes[4] = {9, 8, 7, 6}, copied[4] = {0};
    assert(write_ram(NULL, 0x1000, bytes, sizeof bytes) == 0);
    assert(read_ram(NULL, 0x1000, copied, sizeof copied) == 0);
    assert(!memcmp(bytes, copied, sizeof bytes));
    return NULL;
}

static void *read_clock_many(void *arg) {
    size_t thread = (size_t)(uintptr_t)arg;
    uint64_t *samples = clock_samples + thread * CLOCK_READS;
    for (size_t i = 0; i < CLOCK_READS; i++) {
        assert(read_clock(NULL, &samples[i]) == 0);
        if (i) assert(samples[i] > samples[i-1]);
    }
    return NULL;
}

static int compare_clock_samples(const void *a, const void *b) {
    uint64_t left = *(const uint64_t *)a, right = *(const uint64_t *)b;
    return (left > right) - (left < right);
}

static void *create_instruction_sites(void *arg) {
    uint64_t base = (uint64_t)(uintptr_t)arg * 4096;
    for (uint64_t i = 0; i < 1000; i++) {
        InstructionSite *site = new_instruction_site(base + i, base);
        assert(site && site->pc == base + i && site->tb_pc == base);
    }
    return NULL;
}

// Exercise publication while initialization is paused inside the timer setup.
static pthread_mutex_t init_test_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t init_test_cv = PTHREAD_COND_INITIALIZER;
static int init_test_wait, init_test_entered, init_test_release, init_test_fail;
static int init_test_pump_closed, init_test_partition_closed;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
uint64_t PoufPartitionCreateWithX64SynIC(PoufPartitionOps* ops, void* opaque, uint32_t vpCount, uint8_t* heartbeatID, PoufPartitionDevices* devices, PoufPartitionX64Ops* cpuOps, void* cpuOpaque, PoufPartitionAutoEOIOps* autoOps, void* autoOpaque, PoufPartitionReferenceClockOps* clockOps, void* clockOpaque, uint32_t timers, PoufPartitionSynICOverlayOps* pageOps, void* pageOpaque, char* errbuf, size_t errcap) { assert(atomic_load(&partition) == 0); return 123; }
uint64_t PoufPartitionCreateWithX64LazyTimers(PoufPartitionOps* ops, void* opaque, uint32_t vpCount, uint8_t* heartbeatID, PoufPartitionDevices* devices, PoufPartitionX64Ops* cpuOps, void* cpuOpaque, PoufPartitionAutoEOIOps* autoOps, void* autoOpaque, PoufPartitionReferenceClockOps* clockOps, void* clockOpaque, PoufPartitionSynICOverlayOps* pageOps, void* pageOpaque, PoufPartitionLazyTimerOps* lazyOps, void* lazyOpaque, char* errbuf, size_t errcap) { assert(atomic_load(&partition) == 0); return 123; }
uint64_t PoufPartitionCreateWithX64TimeSync(PoufPartitionOps* ops, void* opaque, uint32_t vpCount, uint8_t* heartbeatID, PoufPartitionDevices* devices, PoufPartitionX64Ops* cpuOps, void* cpuOpaque, PoufPartitionAutoEOIOps* autoOps, void* autoOpaque, PoufPartitionReferenceClockOps* clockOps, void* clockOpaque, PoufPartitionSynICOverlayOps* pageOps, void* pageOpaque, PoufPartitionLazyTimerOps* lazyOps, void* lazyOpaque, char* errbuf, size_t errcap) { assert(atomic_load(&partition) == 0); return 123; }
uint64_t PoufPartitionCreateWithX64Services(PoufPartitionOps* ops, void* opaque, uint32_t vpCount, uint8_t* heartbeatID, PoufPartitionDevices* devices, PoufPartitionX64Ops* cpuOps, void* cpuOpaque, PoufPartitionAutoEOIOps* autoOps, void* autoOpaque, PoufPartitionReferenceClockOps* clockOps, void* clockOpaque, PoufPartitionSynICOverlayOps* pageOps, void* pageOpaque, PoufPartitionLazyTimerOps* lazyOps, void* lazyOpaque, uint32_t timeSync, char* errbuf, size_t errcap) { assert(atomic_load(&partition) == 0); return 123; }
int PoufPartitionTimerPumpCreate(uint64_t handle, uint64_t generation, uint64_t maxPoll, uint64_t retry, PoufPartitionTimerPumpOps* ops, void* opaque, char* errbuf, size_t errcap) { assert(handle == 123 && atomic_load(&partition) == 0); return 0; }
int PoufPartitionTimerPumpResume(uint64_t handle, int64_t ns, char* errbuf, size_t errcap) { assert(handle == 123 && atomic_load(&partition) == 0);
    pthread_mutex_lock(&init_test_mu);
    if (init_test_wait) {
        init_test_entered = 1;
        pthread_cond_signal(&init_test_cv);
        while (!init_test_release) pthread_cond_wait(&init_test_cv, &init_test_mu);
    }
    pthread_mutex_unlock(&init_test_mu);
    if (init_test_fail) { snprintf(errbuf, errcap, "resume failed"); return -1; }
    return 0; }
int PoufPartitionTimerPumpClose(uint64_t handle, uint32_t* closed, char* errbuf, size_t errcap) { assert(handle == 123 && atomic_load(&partition) == 0); init_test_pump_closed++; *closed = 1; return 0; }
int PoufPartitionClose(uint64_t handle, char* errbuf, size_t errcap) { assert(handle == 123 && atomic_load(&partition) == 0); init_test_partition_closed++; return 0; }
#pragma GCC diagnostic pop
static void *init_test_thread(void *unused) {
    (void)unused;
    char error[256] = {0};
    assert(ensure_partition(error, sizeof error) == 0);
    return NULL;
}

static int idle_pump_calls;
static int idle_pump_to_ap(int force) {
    assert(force == 0 && idle_callback_active);
    idle_pump_calls++;
    return inject_auto(NULL, 1, 0x52);
}
static int idle_pump_noop(int force) { (void)force; return 0; }
static _Atomic unsigned mock_worker_ticks;
static _Atomic int page_reader_stop, page_reader_bad, page_reader_ready;
static _Atomic unsigned page_reader_samples;
static void *sample_published_page(void *unused) {
    (void)unused;
    do {
        uint64_t page = atomic_load_explicit(&published_message_page[0], memory_order_acquire);
        if (page != 0 && page != 0x1000) atomic_store(&page_reader_bad, 1);
        atomic_fetch_add(&page_reader_samples, 1);
        atomic_store(&page_reader_ready, 1);
    } while (!atomic_load(&page_reader_stop));
    return NULL;
}
// Host DMA reads must never observe a partially swapped overlay page.
static void *sample_overlay_contents(void *unused) {
    (void)unused;
    uint8_t page[4096];
    do {
        if (read_ram(NULL, 0x1000, page, sizeof page)) {
            atomic_store(&page_reader_bad, 1);
        } else {
            uint8_t expected = page[0];
            if (expected != 0 && expected != 0x11) atomic_store(&page_reader_bad, 1);
            for (size_t i = 1; i < sizeof page; i++)
                if (page[i] != expected) atomic_store(&page_reader_bad, 1);
        }
        atomic_fetch_add(&page_reader_samples, 1);
        atomic_store(&page_reader_ready, 1);
    } while (!atomic_load(&page_reader_stop));
    return NULL;
}
static _Atomic unsigned memory_workers_ready, memory_workers_done;
static void *overlay_blocked_memory_worker(void *arg) {
    uintptr_t op = (uintptr_t)arg;
    uint64_t address = 0x5000 + op * 16;
    uint32_t word = 0;
    uint8_t bytes[4] = {1, 2, 3, 4};
    atomic_fetch_add(&memory_workers_ready, 1);
    int rc;
    switch (op) {
    case 0: rc = read_ram(NULL, address, bytes, sizeof bytes); break;
    case 1: rc = write_ram(NULL, address, bytes, sizeof bytes); break;
    case 2: rc = load32(NULL, address, &word); break;
    case 3: rc = store32(NULL, address, 7); break;
    default: rc = or32(NULL, address, 1, &word); break;
    }
    if (rc) atomic_store(&page_reader_bad, 1);
    atomic_fetch_add(&memory_workers_done, 1);
    return NULL;
}
static int mock_worker_pump(int force) {
    assert(force == 1);
    atomic_fetch_add(&mock_worker_ticks, 1);
    return 0;
}

int main(void) {
    uint64_t sec_rbp = 0x12345000;
    reg_rbp = &sec_rbp;
    firmware_sec_fv = sec_rbp;
    on_sec_entry(0, NULL);
    assert(atomic_load(&firmware_sec_entered) == 1);
    sec_rbp = 0; // Guest code can later execute at the SEC virtual address.
    on_sec_entry(0, NULL);
    pid_t sec_child = fork();
    assert(sec_child >= 0);
    if (sec_child == 0) {
        atomic_store(&firmware_sec_entered, 0);
        on_sec_entry(0, NULL);
        _exit(0);
    }
    int sec_status;
    assert(waitpid(sec_child, &sec_status, 0) == sec_child);
    assert(WIFEXITED(sec_status) && WEXITSTATUS(sec_status) == 92);
    failure("backend write failed");
    assert(failure_output_calls == 1 && strcmp(failure_output, "pouf VMBus probe failed: backend write failed\n") == 0);
    char long_failure[1400];
    memset(long_failure, 'x', sizeof long_failure - 1);
    long_failure[sizeof long_failure - 1] = 0;
    failure(long_failure);
    assert(failure_output_calls == 2 && strlen(failure_output) < sizeof failure_output - 1 &&
           failure_output[strlen(failure_output) - 1] == '\n');
    failure(NULL);
    assert(failure_output_calls == 3 && strcmp(failure_output, "pouf VMBus probe failed: unknown error\n") == 0);
    InstructionSite alias = {.pc = UINT64_C(0xffff800000005005), .tb_pc = UINT64_C(0xffff800000005000)};
    uint64_t efer = 0x400, current = UINT64_C(0xffff800000205000);
    high_alias_translation = 1;
    assert(instruction_pc(&alias, current, 0x80000001, 0x18, &efer) == current + 5);
    InstructionSite la57_alias = {.pc = UINT64_C(0xff68000000005005), .tb_pc = UINT64_C(0xff68000000005000)};
    uint64_t la57_current = UINT64_C(0xff68000000205000);
    assert(instruction_pc(&la57_alias, la57_current, 0x80000001, 0x18, &efer) == la57_current + 5);
    assert(high_x86_address(la57_current) && !high_x86_address(UINT64_C(0x00ffffffffffffff)));
    guest_mode = 1; reg_efer = &efer;
    assert(high_supervisor_hypercall(0, la57_current, 0x80000001, 0x18));
    assert(!high_supervisor_hypercall(0, la57_current, 0x80000001, 0x1b));
    assert(!high_supervisor_hypercall(0, la57_current, 1, 0x18));
    guest_mode = 0; reg_efer = NULL;
    assert(instruction_pc(&alias, current, 0x80000001, 0x18, NULL) == alias.pc);
    efer = 0;
    assert(instruction_pc(&alias, current, 0x80000001, 0x18, &efer) == alias.pc);
    efer = 0x400;
    assert(instruction_pc(&alias, current, 1, 0x18, &efer) == alias.pc);
    high_alias_translation = 0;
    assert(instruction_pc(&alias, current, 0x80000001, 0x18, &efer) == alias.pc);
    static_instruction_pc = 1;
    assert(instruction_pc(&alias, current, 0x80000001, 0x18, &efer) == alias.pc);
    static_instruction_pc = 0;
    InstructionSite real_site = {.pc = 0x9032, .tb_pc = 0x902c};
    assert(real_mode_resume(&real_site, 0x2c, 0x900, 0x9034) == 0x34);
    assert(real_mode_resume(&real_site, 0x2d, 0x900, 0x9034) == 0x9034);
    assert(real_mode_resume(&real_site, 0x2c, 0x901, 0x9034) == 0x9034);
    assert(real_mode_resume(&real_site, 0x2c, 0x900, 0x19000) == 0x19000);
    char init_error[256] = {0};
    firmware_timer_probe = 1;
    init_test_fail = 1;
    assert(ensure_partition(init_error, sizeof init_error) != 0);
    assert(strcmp(init_error, "resume failed") == 0 && atomic_load(&partition) == 0);
    assert(init_test_pump_closed == 1 && init_test_partition_closed == 1);
    init_test_fail = 0;
    init_test_wait = 1;
    pthread_t initializer;
    assert(pthread_create(&initializer, NULL, init_test_thread, NULL) == 0);
    pthread_mutex_lock(&init_test_mu);
    while (!init_test_entered) pthread_cond_wait(&init_test_cv, &init_test_mu);
    assert(atomic_load_explicit(&partition, memory_order_acquire) == 0);
    init_test_release = 1;
    pthread_cond_signal(&init_test_cv);
    pthread_mutex_unlock(&init_test_mu);
    assert(pthread_join(initializer, NULL) == 0);
    assert(atomic_load_explicit(&partition, memory_order_acquire) == 123);
    atomic_store(&partition, 0);
    firmware_timer_probe = 0;

    pthread_t threads[CLOCK_THREADS];
    for (size_t i = 0; i < CLOCK_THREADS; i++)
        assert(pthread_create(&threads[i], NULL, read_clock_many, (void *)(uintptr_t)i) == 0);
    for (size_t i = 0; i < CLOCK_THREADS; i++) assert(pthread_join(threads[i], NULL) == 0);
    qsort(clock_samples, CLOCK_THREADS * CLOCK_READS, sizeof(uint64_t), compare_clock_samples);
    for (size_t i = 1; i < CLOCK_THREADS * CLOCK_READS; i++) assert(clock_samples[i] > clock_samples[i-1]);
    for (size_t i = 0; i < CLOCK_THREADS; i++)
        assert(pthread_create(&threads[i], NULL, create_instruction_sites, (void *)(uintptr_t)i) == 0);
    for (size_t i = 0; i < CLOCK_THREADS; i++) assert(pthread_join(threads[i], NULL) == 0);
    assert(instruction_site_count == CLOCK_THREADS * 1000);
    on_flush(0, NULL);
    assert(instruction_site_count == 0 && instruction_sites == NULL);
    instruction_site_count = 262144;
    assert(new_instruction_site(1, 0) == NULL);
    on_flush(0, NULL);
    assert(instruction_site_count == 0);
    static uint64_t rax, rbx, rdx, rcx = 0x40000020, ap_cr0 = 1, ap_cs, ap_rip;
    secondary.rax = &rax; secondary.rdx = &rdx; secondary.rcx = &rcx;
    secondary.rbx = &rbx; secondary.cr0 = &ap_cr0; secondary.cs = &ap_cs; secondary.rip = &ap_rip; partition = 123;
    InstructionSite cpuid_site = {.pc = 0x1232, .tb_pc = 0x1230};
    rax = 0x40000003; ap_cs = 3; ap_rip = 0x4000; expected_next_pc = 0x4004;
    firmware_timer_probe = 1;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_cpuid(&cpuid_site);
        assert(!"secondary CPUID did not advance PC");
    }
    assert(secondary_cpuid_calls == 1 && rax == 0x6e && rbx == 0x30 && rcx == 0 && rdx == 0);
    rax = 1; on_secondary_cpuid(&cpuid_site);
    assert(secondary_cpuid_calls == 1 && rax == 1);
    rax = 0x40000003; ap_cs = 0x18; ap_cr0 = 0x80000001; ap_rip = current;
    secondary.efer = &efer; high_alias_translation = 1; expected_next_pc = current + 7;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_cpuid(&alias);
        assert(!"secondary high-half CPUID did not advance PC");
    }
    assert(secondary_cpuid_calls == 2 && rax == 0x6e);
    high_alias_translation = 0; ap_cr0 = 1;
    firmware_timer_probe = 0; ap_cs = 0; expected_next_pc = 0x1234; rcx = 0x40000020;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_rdmsr((void *)(uintptr_t)0x1234);
        assert(!"reference-counter read did not advance PC");
    }
    assert(rax == 0x9abcdef0 && rdx == 0x12345678 && secondary_msr_reads == 1);
    rcx = 0x40000002;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_rdmsr((void *)(uintptr_t)0x1234);
        assert(!"VP-index read did not advance PC");
    }
    assert(rax == 1 && rdx == 0 && secondary_msr_reads == 2);
    ap_cs = 3;
    on_secondary_rdmsr((void *)(uintptr_t)0x1234);
    ap_cs = 0; rcx = 0x40000074;
    on_secondary_rdmsr((void *)(uintptr_t)0x1234);
    assert(secondary_msr_reads == 2);
    rcx = 0x40000080;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_rdmsr((void *)(uintptr_t)0x1234);
        assert(!"SynIC control read did not advance PC");
    }
    assert(rax == 1 && rdx == 0 && secondary_msr_reads == 3);
    assert(init_ap_wake() == 0);
    idle_pump_mode = 1;
    GuestNetwork synic_wait = {.fd = -1};
    atomic_store(&timer_refresh_needed, 0);
    rcx = 0x40000083; rax = 0x87654001; rdx = 0x12345678;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_wrmsr((void *)(uintptr_t)0x1234);
        assert(!"SynIC page write did not advance PC");
    }
    assert(secondary_msr_writes == 1 && secondary_msr_reg == 0x40000083 &&
           secondary_msr_value == UINT64_C(0x1234567887654001));
    assert(!atomic_load(&timer_refresh_needed)); // no timer scheduler in this mode
    assert(wait_network(&synic_wait, 0) == 1);
    assert(wait_network(&synic_wait, 0) == 0);
    ap_cs = 3;
    on_secondary_wrmsr((void *)(uintptr_t)0x1234);
    ap_cs = 0; rcx = 0x40000074;
    on_secondary_wrmsr((void *)(uintptr_t)0x1234);
    assert(secondary_msr_writes == 1);
    assert(wait_network(&synic_wait, 0) == 0);
    close(ap_wake_pipe[0]); close(ap_wake_pipe[1]);
    ap_wake_pipe[0] = ap_wake_pipe[1] = -1;
    idle_pump_mode = 0;
    rcx = 0x40000073; rax = 0x3001; rdx = 0;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_wrmsr((void *)(uintptr_t)0x1234);
        assert(!"secondary assist write did not advance PC");
    }
    assert(secondary_msr_writes == 2 && secondary_msr_reg == 0x40000073 && secondary_msr_value == 0x3001);
    if (!setjmp(pm_pc_jump)) {
        on_secondary_rdmsr((void *)(uintptr_t)0x1234);
        assert(!"secondary assist read did not advance PC");
    }
    assert(secondary_msr_reads == 4 && rax == 1 && rdx == 0);
    rcx = 0x400000b1;
    on_secondary_wrmsr((void *)(uintptr_t)0x1234);
    assert(secondary_msr_writes == 2);
    firmware_timer_probe = 1; rax = 0x1234; rdx = 0;
    assert(init_ap_wake() == 0);
    idle_pump_mode = 1;
    GuestNetwork timer_wait = {.fd = -1};
    atomic_store(&timer_refresh_needed, 0);
    if (!setjmp(pm_pc_jump)) {
        on_secondary_wrmsr((void *)(uintptr_t)0x1234);
        assert(!"secondary timer write did not advance PC");
    }
    assert(secondary_msr_writes == 3 && secondary_msr_reg == 0x400000b1 &&
           secondary_msr_value == 0x1234 && atomic_load(&timer_refresh_needed));
    assert(wait_network(&timer_wait, 0) == 1);
    assert(wait_network(&timer_wait, 0) == 0);
    close(ap_wake_pipe[0]); close(ap_wake_pipe[1]);
    ap_wake_pipe[0] = ap_wake_pipe[1] = -1;
    idle_pump_mode = 0;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_rdmsr((void *)(uintptr_t)0x1234);
        assert(!"secondary timer read did not advance PC");
    }
    assert(secondary_msr_reads == 5 && rax == 1 && rdx == 0);
    guest_mode = 1; high_alias_translation = 1; ap_cr0 = 0x80000001; ap_cs = 0x18; ap_rip = current;
    expected_next_pc = current + 7; rcx = 0x40000080;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_rdmsr(&alias);
        assert(!"secondary aliased RDMSR did not advance PC");
    }
    assert(secondary_msr_reads == 6);
    rax = 0; rdx = 0;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_wrmsr(&alias);
        assert(!"secondary aliased WRMSR did not advance PC");
    }
    assert(secondary_msr_writes == 4 && secondary_msr_reg == 0x40000080);
    guest_mode = 0; high_alias_translation = 0; ap_cr0 = 1; ap_cs = 0;
    expected_next_pc = 0x1234;
    for (uint32_t reg = 0x40000000; reg <= 0x40000001; reg++) {
        rcx = reg; rax = rdx = UINT64_MAX;
        if (!setjmp(pm_pc_jump)) {
            on_secondary_rdmsr((void *)(uintptr_t)0x1234);
            assert(!"secondary partition-wide MSR read did not advance PC");
        }
        assert(secondary_msr_read_reg == reg && rax == 1 && rdx == 0);
    }
    assert(secondary_msr_reads == 8);
    ap_cs = 3; rcx = 0x40000000;
    on_secondary_rdmsr((void *)(uintptr_t)0x1234);
    assert(secondary_msr_reads == 8);
    guest_mode = 1; ap_cr0 = 0; ap_cs = 0x900; ap_rip = 0x2c;
    expected_next_pc = 0x34; rax = 0x40000003;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_cpuid(&real_site);
        assert(!"segmented AP CPUID did not advance IP");
    }
    assert(secondary_cpuid_calls == 3);
    rcx = 0x40000080; rax = 1; rdx = 0;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_wrmsr(&real_site);
        assert(!"segmented AP WRMSR did not advance IP");
    }
    assert(secondary_msr_writes == 5 && secondary_msr_reg == 0x40000080);
    guest_mode = 0; ap_cr0 = 1; ap_cs = 0;
    // Partition-wide writes are intercepted on the AP only in page mode and
    // only for privileged guests, just like the BSP path.
    expected_next_pc = 0x1234; page_mode = 0; rcx = 0x40000000;
    on_secondary_wrmsr((void *)(uintptr_t)0x1234);
    assert(secondary_msr_writes == 5);
    page_mode = 1; ap_cs = 3;
    on_secondary_wrmsr((void *)(uintptr_t)0x1234);
    assert(secondary_msr_writes == 5);
    ap_cs = 0;
    for (uint32_t reg = 0x40000000; reg <= 0x40000001; reg++) {
        rcx = reg; rax = 0x87654001; rdx = 0x12345678;
        if (!setjmp(pm_pc_jump)) {
            on_secondary_wrmsr((void *)(uintptr_t)0x1234);
            assert(!"secondary partition-wide MSR write did not advance PC");
        }
        assert(secondary_msr_reg == reg && secondary_msr_value == UINT64_C(0x1234567887654001));
    }
    assert(secondary_msr_writes == 7);
    page_mode = 0;
    // AP SignalEvent can queue work that only the BSP pump drains.
    hypercall_page = 0x1000; secondary.marker_valid = 1; secondary.marker_mode = 1;
    rcx = 0x1005d; rdx = 0x1001; rax = rbx = 0; expected_next_pc = 0x1009;
    marker_transition_during_translation = 1;
    on_secondary_hypercall((void *)(uintptr_t)0x1009);
    assert(secondary_hypercall_calls == 0 && !secondary.marker_valid);
    secondary.marker_valid = 1;
    atomic_store(&timer_refresh_needed, 0);
    assert(init_ap_wake() == 0);
    idle_pump_mode = 1;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_hypercall((void *)(uintptr_t)0x1009);
        assert(!"AP hypercall did not advance PC");
    }
    assert(secondary_hypercall_calls == 1 && atomic_load(&timer_refresh_needed) == 1);
    GuestNetwork waiting = {.fd = -1};
    assert(wait_network(&waiting, 0) == 1);
    assert(wait_network(&waiting, 0) == 0);
    close(ap_wake_pipe[0]); close(ap_wake_pipe[1]);
    ap_wake_pipe[0] = ap_wake_pipe[1] = -1;
    idle_pump_mode = 0;
    assert(!secondary.marker_valid && rax == 0);
    atomic_store(&timer_refresh_needed, 0);
    on_secondary_hypercall((void *)(uintptr_t)0x1009);
    assert(secondary_hypercall_calls == 1 && !atomic_load(&timer_refresh_needed));
    secondary.marker_valid = 1; secondary_hypercall_fail = 1;
    on_secondary_hypercall((void *)(uintptr_t)0x1009);
    assert(secondary_hypercall_calls == 2 && !atomic_load(&timer_refresh_needed));
    secondary_hypercall_fail = 0;
    InstructionSite alias_marker = {.pc = UINT64_C(0xffff800000005002), .tb_pc = UINT64_C(0xffff800000005000), .marker_mode = 1};
    InstructionSite alias_hypercall = {.pc = UINT64_C(0xffff800000005006), .tb_pc = UINT64_C(0xffff800000005000)};
    guest_mode = 1; smp_probe = 1; high_alias_translation = 1; hypercall_page = 0x5000;
    ap_cr0 = 0x80000001; ap_cs = 0x18; ap_rip = current; secondary.efer = &efer;
    on_mode_marker(1, &alias_marker);
    // Model an outer marker followed by a nested marker and hypercall.
    on_mode_marker(1, &alias_marker);
    assert(secondary.marker_valid && secondary.marker_mode == 1);
    rcx = 0x1005d; rdx = 0x1001; rax = rbx = 0; expected_next_pc = current + 9;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_hypercall(&alias_hypercall);
        assert(!"AP aliased hypercall did not advance PC");
    }
    assert(secondary_hypercall_calls == 3 && !secondary.marker_valid);
    // A 57-bit kernel may map the same hypercall page below the 48-bit
    // high-half cutoff; the runtime alias still has to resolve to the GPA.
    alias_hypercall.pc = UINT64_C(0xff68000000005006);
    alias_hypercall.tb_pc = UINT64_C(0xff68000000005000);
    ap_rip = UINT64_C(0xff68000000205000);
    expected_next_pc = ap_rip + 9;
    rcx = 0x1005d; rdx = 0x1001; rax = rbx = 0;
    if (!setjmp(pm_pc_jump)) {
        on_secondary_hypercall(&alias_hypercall);
        assert(!"AP high-half hypercall without marker did not advance PC");
    }
    assert(secondary_hypercall_calls == 4 && !secondary.marker_valid);
    efer = 0;
    on_secondary_hypercall(&alias_hypercall);
    assert(secondary_hypercall_calls == 4);
    efer = 0x400; ap_cs = 3;
    on_secondary_hypercall(&alias_hypercall);
    assert(secondary_hypercall_calls == 4);
    ap_cs = 0x18;
    secondary.marker_valid = 1; secondary.rip = NULL;
    on_mode_marker(1, &alias_marker);
    assert(!secondary.marker_valid); // failed context reads must discard stale markers
    secondary.rip = &ap_rip; guest_mode = 0; smp_probe = 0; high_alias_translation = 0;
    ap_cr0 = 1; ap_cs = 0; hypercall_page = 0; expected_next_pc = 0x1234;
    firmware_timer_probe = 0; atomic_store(&timer_refresh_needed, 0);
    secondary = (struct secondary_registers){0}; partition = 0;
    smp_probe = 1;
    uint32_t available = 0;
    assert(probe_lazy_available(NULL, 0, &available) == 0 && available == 1);
    available = 0;
    assert(probe_lazy_available(NULL, 1, &available) == 0 && available == 1);
    assert(probe_lazy_available(NULL, 2, &available) != 0);
    shared_ram = guest_ram; shared_ram_size = sizeof guest_ram;
    uint32_t word = 0, previous = 0;
    assert(store32(NULL, 0x1000, 0x10203040) == 0);
    assert(load32(NULL, 0x1000, &word) == 0 && word == 0x10203040);
    assert(or32(NULL, 0x1000, 0x80000001, &previous) == 0 && previous == 0x10203040);
    assert(load32(NULL, 0x1000, &word) == 0 && word == 0x90203041);
    assert(load32(NULL, 0x1001, &word) != 0 && store32(NULL, 0x7000, 1) != 0);
    assert(or32(NULL, 0x1000, 1, NULL) != 0 && load32(NULL, 0x1000, NULL) != 0);
    // Direct shared-memory I/O must not depend on vCPU-context plugin calls.
    // Deliberately make both plugin stubs fail and verify the data path.
    shared_ram_io = 1; short_read = 1; fail_write_address = 0x1000; fail_write_count = 1;
    uint8_t bytes[4] = {9, 8, 7, 6}, copied[4] = {0};
    pthread_t shared_worker;
    assert(pthread_create(&shared_worker, NULL, shared_ram_io_worker, NULL) == 0);
    assert(pthread_join(shared_worker, NULL) == 0);
    assert(fail_write_count == 1);
    shared_ram_size = 0x1003;
    assert(read_ram(NULL, 0x1000, copied, sizeof copied) != 0);
    assert(write_ram(NULL, 0x1000, bytes, sizeof bytes) != 0);
    assert(read_ram(NULL, 0x6200, copied, 1) != 0);
    assert(read_ram(NULL, UINT64_MAX, copied, 1) != 0);
    shared_ram_io = 0; short_read = 0; fail_write_count = 0;
    shared_ram = NULL; shared_ram_size = 0;
    uint8_t snapshot[4] = {0xa5, 0xa5, 0xa5, 0xa5};
    short_read = 1;
    assert(read_ram(NULL, 0x1000, snapshot, sizeof snapshot) != 0);
    assert(snapshot[0] == 0xa5 && snapshot[1] == 0xa5 && snapshot[2] == 0xa5 && snapshot[3] == 0xa5);
    short_read = 0;
    assert(read_ram(NULL, 0x1000, snapshot, sizeof snapshot) == 0);
    assert(read_ram(NULL, 0x1000, NULL, 1) != 0 && write_ram(NULL, 0x1000, NULL, 1) != 0);
    assert(load32(NULL, 0x1000, NULL) != 0 && or32(NULL, 0x1000, 1, NULL) != 0);
    memset(guest_ram + 0x1000, 0x11, 4096);
    memset(guest_ram + 0x2000, 0x22, 4096);
    memset(guest_ram + 0x3000, 0x33, 4096);
    memset(guest_ram + 0x4000, 0x44, 4096);
    assert(set_synic_pages(NULL, 0, 0, 0, 0x1000, 0x2000) == 0);
    assert(set_synic_pages(NULL, 1, 0, 0, 0x3000, 0x4000) == 0);
    assert(atomic_load(&published_message_page[0]) == 0x1000 && atomic_load(&published_message_page[1]) == 0x3000);
    assert(guest_ram[0x1000] == 0 && guest_ram[0x3000] == 0);
    // Both roles belong to one atomic SynIC transition; exchanging their
    // pages is valid and must preserve the original backing pages.
    assert(set_synic_pages(NULL, 0, 0x1000, 0x2000, 0x2000, 0x1000) == 0);
    assert(set_synic_pages(NULL, 0, 0x2000, 0x1000, 0x1000, 0x2000) == 0);
    guest_ram[0x1000] = 0xaa; guest_ram[0x3000] = 0xbb;
    // Another VP, an assist page, or the hypercall page must never replace
    // either VP's live SynIC mapping, even when another target is free.
    page_mode = 1;
    assert(set_synic_pages(NULL, 1, 0x3000, 0x4000, 0x5000, 0x1000) == POUF_PARTITION_BAD_REGISTER);
    assert(set_synic_pages(NULL, 1, 0x3000, 0x4000, 0x2000, 0x4000) == POUF_PARTITION_BAD_REGISTER);
    assert(set_assist_overlay(NULL, 0, 0, 0, 1, 0x1000) == POUF_PARTITION_BAD_REGISTER);
    assert(set_hypercall_overlay(NULL, 0, 0, 1, 0x3000) == POUF_PARTITION_BAD_REGISTER);
    assert(guest_ram[0x1000] == 0xaa && guest_ram[0x3000] == 0xbb &&
           message_shadow[1].page == 0x3000 && event_shadow[1].page == 0x4000 &&
           atomic_load(&published_message_page[1]) == 0x3000 && !hypercall_page && !assist_shadow[0].enabled);
    page_mode = 0;
    fail_write_address = 0x3000; fail_write_count = 1;
    assert(set_synic_pages(NULL, 1, 0x3000, 0x4000, 0, 0) != 0);
    assert(atomic_load(&published_message_page[1]) == 0x3000 && guest_ram[0x3000] == 0xbb);
    assert(set_synic_pages(NULL, 1, 0x3000, 0x4000, 0, 0) == 0);
    assert(atomic_load(&published_message_page[1]) == 0 && atomic_load(&published_message_page[0]) == 0x1000);
    assert(guest_ram[0x1000] == 0xaa && guest_ram[0x3000] == 0x33 && guest_ram[0x4000] == 0x44);
    assert(set_synic_pages(NULL, 0, 0x1000, 0x2000, 0, 0) == 0);
    assert(atomic_load(&published_message_page[0]) == 0);
    assert(guest_ram[0x1000] == 0x11 && guest_ram[0x2000] == 0x22);
    assert(set_synic_pages(NULL, 2, 0, 0, 0x1000, 0x2000) != 0);
    pthread_t page_reader;
    atomic_store(&page_reader_stop, 0); atomic_store(&page_reader_bad, 0);
    atomic_store(&page_reader_ready, 0); atomic_store(&page_reader_samples, 0);
    assert(pthread_create(&page_reader, NULL, sample_published_page, NULL) == 0);
    struct timespec page_delay = {0, 1000000};
    for (unsigned i = 0; i < 1000 && !atomic_load(&page_reader_ready); i++) nanosleep(&page_delay, NULL);
    assert(atomic_load(&page_reader_ready));
    for (unsigned i = 0; i < 1000; i++) {
        assert(set_synic_pages(NULL, 0, 0, 0, 0x1000, 0) == 0);
        assert(set_synic_pages(NULL, 0, 0x1000, 0, 0, 0) == 0);
    }
    atomic_store(&page_reader_stop, 1);
    assert(pthread_join(page_reader, NULL) == 0 && !atomic_load(&page_reader_bad) && atomic_load(&page_reader_samples));
    // Exercise the direct host-memory path concurrently with page changes.
    shared_ram = guest_ram; shared_ram_size = sizeof guest_ram; shared_ram_io = 1;
    atomic_store(&page_reader_stop, 0); atomic_store(&page_reader_bad, 0);
    atomic_store(&page_reader_ready, 0); atomic_store(&page_reader_samples, 0);
    assert(pthread_create(&page_reader, NULL, sample_overlay_contents, NULL) == 0);
    for (unsigned i = 0; i < 1000 && !atomic_load(&page_reader_ready); i++) nanosleep(&page_delay, NULL);
    assert(atomic_load(&page_reader_ready));
    for (unsigned i = 0; i < 1000; i++) {
        assert(set_synic_pages(NULL, 0, 0, 0, 0x1000, 0) == 0);
        assert(set_synic_pages(NULL, 0, 0x1000, 0, 0, 0) == 0);
    }
    atomic_store(&page_reader_stop, 1);
    assert(pthread_join(page_reader, NULL) == 0 && !atomic_load(&page_reader_bad) && atomic_load(&page_reader_samples));
    // All host-memory callback kinds must wait for an overlay transition.
    pthread_t blocked[5];
    atomic_store(&memory_workers_ready, 0); atomic_store(&memory_workers_done, 0);
    atomic_store(&page_reader_bad, 0);
    assert(pthread_rwlock_wrlock(&overlay_ram_lock) == 0);
    for (uintptr_t i = 0; i < 5; i++)
        assert(pthread_create(&blocked[i], NULL, overlay_blocked_memory_worker, (void *)i) == 0);
    for (unsigned i = 0; i < 1000 && atomic_load(&memory_workers_ready) != 5; i++) nanosleep(&page_delay, NULL);
    assert(atomic_load(&memory_workers_ready) == 5);
    struct timespec block_delay = {0, 20000000};
    nanosleep(&block_delay, NULL);
    assert(atomic_load(&memory_workers_done) == 0);
    assert(pthread_rwlock_unlock(&overlay_ram_lock) == 0);
    for (unsigned i = 0; i < 5; i++) assert(pthread_join(blocked[i], NULL) == 0);
    assert(atomic_load(&memory_workers_done) == 5 && !atomic_load(&page_reader_bad));
    // A delayed mediated write must not hold the overlay lock. Disjoint
    // transitions can complete, but changing any intersecting overlay is a
    // fatal diagnostic error until the write is acknowledged.
    int memory_pair[2];
    page_mode = 1;
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, memory_pair) == 0);
    worker_memory_fd = memory_pair[0]; worker_memory_mode = 1; worker_memory_sequence = 0;
    pthread_t mediated_worker;
    assert(pthread_create(&mediated_worker, NULL, mediated_reservation_worker, NULL) == 0);
    uint8_t request[28], reply[16] = {0};
    assert(recv(memory_pair[1], request, sizeof request, MSG_WAITALL) == sizeof request);
    assert(pthread_rwlock_rdlock(&overlay_ram_lock) == 0);
    assert(mediated_write_active);
    assert(pthread_rwlock_unlock(&overlay_ram_lock) == 0);
    assert(set_synic_pages(NULL, 0, 0, 0, 0x3000, 0) == 0);
    int previous_failures = failure_output_calls;
    assert(page_mode && hypercall_page == 0);
    assert(set_synic_pages(NULL, 1, 0, 0, 0x1000, 0) != 0);
    assert(failure_output_calls == previous_failures + 1);
    assert(set_hypercall_overlay(NULL, 0, 0, 1, 0x1000) != 0);
    assert(failure_output_calls == previous_failures + 2);
    assert(set_assist_overlay(NULL, 0, 0, 0, 1, 0x1000) != 0);
    assert(failure_output_calls == previous_failures + 3);
    assert(set_synic_pages(NULL, 0, 0x3000, 0, 0, 0) == 0);
    memcpy(reply, request, 4); memcpy(reply + 8, request + 8, 8);
    assert(send(memory_pair[1], reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply);
    void *worker_result = NULL;
    assert(pthread_join(mediated_worker, &worker_result) == 0 && (intptr_t)worker_result == 0);
    assert(!mediated_write_active);
    assert(set_synic_pages(NULL, 0, 0, 0, 0x1000, 0) == 0);
    assert(pthread_rwlock_wrlock(&overlay_ram_lock) == 0);
    mediated_write_active = 1; mediated_write_start = 0x1800; mediated_write_end = 0x1804;
    assert(pthread_rwlock_unlock(&overlay_ram_lock) == 0);
    assert(set_synic_pages(NULL, 0, 0x1000, 0, 0, 0) != 0);
    assert(message_shadow[0].page == 0x1000);
    assert(pthread_rwlock_wrlock(&overlay_ram_lock) == 0);
    mediated_write_active = 0;
    assert(pthread_rwlock_unlock(&overlay_ram_lock) == 0);
    assert(set_synic_pages(NULL, 0, 0x1000, 0, 0, 0) == 0);
    close(memory_pair[0]); close(memory_pair[1]);
    // A broken channel can leave a partially committed write; later memory
    // access must fail until the VM has stopped.
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, memory_pair) == 0);
    worker_memory_fd = memory_pair[0]; close(memory_pair[1]);
    assert(pthread_create(&mediated_worker, NULL, mediated_reservation_worker, NULL) == 0);
    assert(pthread_join(mediated_worker, &worker_result) == 0 && (intptr_t)worker_result != 0);
    assert(!mediated_write_active && atomic_load(&overlay_rollback_failed));
    assert(read_ram(NULL, 0x1000, copied, sizeof copied) != 0);
    atomic_store(&overlay_rollback_failed, 0);
    close(memory_pair[0]); worker_memory_fd = -1; worker_memory_mode = 0;
    shared_ram = NULL; shared_ram_size = 0; shared_ram_io = 0;
    page_mode = 1;
    // Hypercall executable pages must use the plugin write path even when
    // ordinary DMA uses the shared-memory experiment.
    shared_ram = guest_ram; shared_ram_size = sizeof guest_ram; shared_ram_io = 1;
    uint64_t initial_overlay_epoch = atomic_load(&hypercall_overlay_epoch);
    fail_write_address = 0x1000; fail_write_count = 1;
    assert(set_hypercall_overlay(NULL, 0, 0, 1, 0x1000) != 0);
    assert(hypercall_page == 0 && guest_ram[0x1000] == 0x11 && atomic_load(&hypercall_overlay_epoch) == initial_overlay_epoch);
    marker_valid = 1; secondary.marker_valid = 1;
    assert(set_hypercall_overlay(NULL, 0, 0, 1, 0x1000) == 0);
    assert(atomic_load(&hypercall_overlay_epoch) == initial_overlay_epoch + 1);
    assert(!marker_valid && !secondary.marker_valid && hypercall_page == 0x1000);
    assert(set_synic_pages(NULL, 1, 0, 0, 0x1000, 0) == POUF_PARTITION_BAD_REGISTER);
    assert(set_assist_overlay(NULL, 1, 0, 0, 1, 0x1000) == POUF_PARTITION_BAD_REGISTER);
    assert(hypercall_page == 0x1000 && !message_shadow[1].page && !assist_shadow[1].enabled);
    marker_valid = 1; secondary.marker_valid = 1;
    assert(set_hypercall_overlay(NULL, 1, 0x1000, 1, 0x2000) == 0);
    assert(atomic_load(&hypercall_overlay_epoch) == initial_overlay_epoch + 2);
    assert(!marker_valid && !secondary.marker_valid && hypercall_page == 0x2000 && guest_ram[0x1000] == 0x11);
    marker_valid = 1; secondary.marker_valid = 1;
    assert(set_hypercall_overlay(NULL, 1, 0x2000, 0, 0) == 0);
    assert(atomic_load(&hypercall_overlay_epoch) == initial_overlay_epoch + 3);
    assert(!marker_valid && !secondary.marker_valid && hypercall_page == 0 && guest_ram[0x2000] == 0x22);
    shared_ram = NULL; shared_ram_size = 0; shared_ram_io = 0;
    assert(set_assist_overlay(NULL, 0, 0, 0, 1, 0x1000) == 0);
    assert(set_assist_overlay(NULL, 1, 0, 0, 1, 0x2000) == 0);
    assert(set_assist_overlay(NULL, 1, 1, 0x2000, 1, 0x1000) == POUF_PARTITION_BAD_REGISTER);
    assert(set_synic_pages(NULL, 0, 0, 0, 0x2000, 0) == POUF_PARTITION_BAD_REGISTER);
    assert(set_hypercall_overlay(NULL, 0, 0, 1, 0x1000) == POUF_PARTITION_BAD_REGISTER);
    assert(guest_ram[0x1000] == 0 && guest_ram[0x2000] == 0);
    guest_ram[0x1000] = 0xaa; guest_ram[0x2000] = 0xbb;
    assert(set_assist_overlay(NULL, 1, 1, 0x2000, 1, 0x3000) == 0);
    assert(guest_ram[0x1000] == 0xaa && guest_ram[0x2000] == 0x22 && guest_ram[0x3000] == 0);
    guest_ram[0x3000] = 0xcc;
    fail_write_address = 0x4000; fail_write_count = 1;
    assert(set_assist_overlay(NULL, 1, 1, 0x3000, 1, 0x4000) != 0);
    assert(assist_shadow[1].enabled && assist_shadow[1].page == 0x3000 &&
           guest_ram[0x3000] == 0xcc && guest_ram[0x4000] == 0x44);
    assert(set_assist_overlay(NULL, 1, 1, 0x3000, 0, 0) == 0 && guest_ram[0x3000] == 0x33);
    assert(set_assist_overlay(NULL, 0, 1, 0x1000, 0, 0) == 0 && guest_ram[0x1000] == 0x11);
    fail_write_address = 0x4000; fail_write_count = 1;
    assert(set_assist_overlay(NULL, 1, 0, 0, 1, 0x4000) != 0);
    assert(!assist_shadow[1].enabled && guest_ram[0x4000] == 0x44);
    assert(set_assist_overlay(NULL, 2, 0, 0, 1, 0x1000) != 0);
    // A hypercall disable can fail after changing part of the page. A
    // successful rollback must restore the live overlay, including writes
    // made after it was enabled, rather than reconstructing the initial stub.
    assert(set_hypercall_overlay(NULL, 0, 0, 1, 0x1000) == 0);
    guest_ram[0x1080] = 0xa5;
    fail_write_address = 0x1000; fail_write_count = 1; fail_write_partial = 1;
    assert(set_hypercall_overlay(NULL, 1, 0x1000, 0, 0) != 0);
    assert(!atomic_load(&overlay_rollback_failed) && hypercall_page == 0x1000 && guest_ram[0x1080] == 0xa5);
    assert(set_hypercall_overlay(NULL, 1, 0x1000, 0, 0) == 0);
    // Each overlay type must poison further callbacks and notify the runner
    // if both the transition and its rollback fail.
    for (unsigned kind = 0; kind < 3; kind++) {
        int failures_before = failure_output_calls;
        fail_write_address = 0x1000; fail_write_count = 2;
        int rc = kind == 0 ? set_synic_pages(NULL, 0, 0, 0, 0x1000, 0) :
                 kind == 1 ? set_hypercall_overlay(NULL, 0, 0, 1, 0x1000) :
                             set_assist_overlay(NULL, 0, 0, 0, 1, 0x1000);
        assert(rc != 0 && atomic_load(&overlay_rollback_failed));
        assert(failure_output_calls == failures_before + 1 &&
               strcmp(failure_output, "pouf VMBus probe failed: overlay rollback failed\n") == 0);
        uint8_t byte = 0;
        uint32_t word = 0;
        assert(read_ram(NULL, 0x1000, &byte, 1) != 0 && write_ram(NULL, 0x1000, &byte, 1) != 0);
        assert(load32(NULL, 0x1000, &word) != 0 && store32(NULL, 0x1000, 0) != 0 &&
               or32(NULL, 0x1000, 1, &word) != 0);
        assert(set_synic_pages(NULL, 0, 0, 0, 0x1000, 0) != 0);
        assert(set_hypercall_overlay(NULL, 0, 0, 1, 0x1000) != 0 &&
               set_assist_overlay(NULL, 0, 0, 0, 1, 0x1000) != 0);
        // Only the test resets this flag; a real runner stops the VM.
        atomic_store(&overlay_rollback_failed, 0);
    }
    fail_write_partial = 0;
    page_mode = 0;
    assert(inject_auto(NULL, 0, 0x40) == 0 && last_msi_address == 0xfee00000 && last_msi_vector == 0x40);
    assert(inject_auto(NULL, 1, 0x51) == 0 && last_msi_address == 0xfee01000 && last_msi_vector == 0x51);
    assert(inject_auto(NULL, 1, 0x52) == POUF_IO_AGAIN);
    firmware_continue = 1;
    assert(init_ap_wake() == 0);
    idle_pump_mode = 1;
    GuestNetwork irq_wait = {.fd = -1};
    timer_refresh_needed = 0;
    last_pump_ns = 42;
    current_irq_vector = 0x52; // another interrupt must not free the AP slot
    on_interrupt(1, 1, 0, 0, NULL);
    assert(eoi_count == 0 && atomic_load(&pending_auto[1]) == 0x151);
    assert(atomic_load(&timer_refresh_needed) == 0 && last_pump_ns == 42);
    assert(wait_network(&irq_wait, 0) == 0);
    current_irq_vector = 0x51;
    short_read = 1;
    on_interrupt(1, 1, 0, 0, NULL);
    assert(eoi_count == 0 && atomic_load(&pending_auto[1]) == 0x151);
    assert(wait_network(&irq_wait, 0) == 0);
    short_read = 0;
    on_interrupt(1, 1, 0, 0, NULL);
    assert(eoi_count == 1 && atomic_load(&pending_auto[1]) == 0 && atomic_load(&pending_auto[0]) == 0x140);
    assert(atomic_load(&timer_refresh_needed) == 1 && last_pump_ns == 42);
    assert(wait_network(&irq_wait, 0) == 1);
    assert(wait_network(&irq_wait, 0) == 0);
    timer_refresh_needed = 0;
    current_irq_vector = 0x40;
    on_interrupt(0, 1, 0, 0, NULL);
    assert(eoi_count == 2 && atomic_load(&pending_auto[0]) == 0);
    assert(atomic_load(&timer_refresh_needed) == 1 && last_pump_ns == 0);
    assert(wait_network(&irq_wait, 0) == 0); // BSP does not signal itself.
    // A guest x2APIC acknowledgement must also make the freed slot
    // immediately available to queued synthetic work.
    hypercall_page = 0x1000;
    x2apic_trampoline_active = 1;
    atomic_store(&pending_auto[0], 0x140);
    timer_refresh_needed = 0;
    last_pump_ns = 42;
    on_x2_ack(0, (void *)(uintptr_t)0x1180); // outside the trampoline
    assert(atomic_load(&pending_auto[0]) == 0x140 && !timer_refresh_needed && last_pump_ns == 42);
    on_x2_ack(0, (void *)(uintptr_t)0x1100);
    assert(atomic_load(&pending_auto[0]) == 0 && timer_refresh_needed && last_pump_ns == 0);
    x2apic_trampoline_active = 0;
    close(ap_wake_pipe[0]); close(ap_wake_pipe[1]);
    ap_wake_pipe[0] = ap_wake_pipe[1] = -1;
    idle_pump_mode = 0;
    // A pending BSP interrupt must not prevent the idle callback from
    // delivering independently queued work to the AP.
    atomic_store(&partition, 123);
    atomic_store(&pending_auto[0], 0x140);
    guest_idle_with_pump(1, idle_pump_to_ap);
    assert(idle_pump_calls == 0);
    guest_idle_with_pump(0, idle_pump_to_ap);
    assert(idle_pump_calls == 1 && !idle_callback_active);
    assert(atomic_load(&pending_auto[0]) == 0x140 && atomic_load(&pending_auto[1]) == 0x152);
    atomic_store(&pending_auto[0], 0);
    atomic_store(&pending_auto[1], 0);
    atomic_store(&partition, 0);
    firmware_continue = 0;
    int msi_pair[2];
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, msi_pair) == 0);
    external_msi_fd = msi_pair[0]; external_msi_mode = 1;
    atomic_store(&external_msi_kernel, 1);
    external_msi_next = 0; external_msi_ids[0] = external_msi_ids[1] = 0;
    // Model a request whose socket send is still in progress and will be
    // rolled back. The callback must not act on its transient token.
    assert(pthread_mutex_lock(&external_msi_lock) == 0);
    atomic_store(&pending_auto[0], 0x151);
    current_irq_vector = 0x51;
    int eoi_before_publication = atomic_load(&eoi_count);
    pthread_t publication_thread;
    atomic_store(&publication_callback_started, 0);
    atomic_store(&publication_callback_done, 0);
    assert(pthread_create(&publication_thread, NULL, publication_interrupt, NULL) == 0);
    struct timespec publication_delay = {0, 1000000};
    for (unsigned i = 0; i < 1000 && !atomic_load(&publication_callback_started); i++)
        nanosleep(&publication_delay, NULL);
    assert(atomic_load(&publication_callback_started));
    for (unsigned i = 0; i < 20; i++) nanosleep(&publication_delay, NULL);
    assert(!atomic_load(&publication_callback_done));
    assert(atomic_load(&eoi_count) == eoi_before_publication);
    atomic_store(&pending_auto[0], 0);
    assert(pthread_mutex_unlock(&external_msi_lock) == 0);
    assert(pthread_join(publication_thread, NULL) == 0);
    assert(atomic_load(&publication_callback_done));
    assert(atomic_load(&eoi_count) == eoi_before_publication);
    uint8_t packet[16] = {0};
    while (send(msi_pair[0], packet, sizeof packet, MSG_DONTWAIT | MSG_NOSIGNAL) == 16) {}
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    assert(inject_auto(NULL, 0, 0x51) == POUF_IO_AGAIN);
    assert(atomic_load(&pending_auto[0]) == 0 && external_msi_ids[0] == 0 && external_msi_next == 0);
    while (recv(msi_pair[1], packet, sizeof packet, MSG_DONTWAIT) == 16) {}
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    assert(inject_auto(NULL, 0, 0x51) == 0);
    assert(inject_auto(NULL, 1, 0x52) == 0);
    assert(inject_auto(NULL, 0, 0x53) == POUF_IO_AGAIN);
    assert(recv(msi_pair[1], packet, sizeof packet, 0) == 16);
    assert(packet[0] == 1 && packet[1] == 0 && packet[2] == 0x51 && packet[8] == 1);
    assert(recv(msi_pair[1], packet, sizeof packet, 0) == 16);
    assert(packet[0] == 1 && packet[1] == 1 && packet[2] == 0x52 && packet[8] == 2);
    current_irq_vector = 0x51;
    on_interrupt(0, 1, 0, 0, NULL);
    assert(recv(msi_pair[1], packet, sizeof packet, 0) == 16);
    assert(packet[0] == 2 && packet[1] == 0 && packet[2] == 0x51 && packet[8] == 1);
    assert(atomic_load(&pending_auto[0]) == 0 && external_msi_ids[0] == 0);
    current_irq_vector = 0x52;
    on_interrupt(1, 1, 0, 0, NULL);
    assert(recv(msi_pair[1], packet, sizeof packet, 0) == 16);
    assert(packet[0] == 2 && packet[1] == 1 && packet[2] == 0x52 && packet[8] == 2);
    assert(atomic_load(&pending_auto[1]) == 0 && external_msi_ids[1] == 0);
    // Saturate the real packet socket after a request. An acknowledgement
    // must report backpressure without discarding the outstanding token.
    assert(inject_auto(NULL, 0, 0x53) == 0);
    assert(recv(msi_pair[1], packet, sizeof packet, 0) == 16);
    assert(packet[0] == 1 && packet[8] == 3);
    memset(packet, 0, sizeof packet);
    while (send(msi_pair[0], packet, sizeof packet, MSG_DONTWAIT | MSG_NOSIGNAL) == 16) {}
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    assert(external_msi_ack(0, 0x153) == -2);
    assert(atomic_load(&pending_auto[0]) == 0x153 && external_msi_ids[0] == 3);
    assert(external_msi_ack(0, 0x154) == -3);
    assert(atomic_load(&pending_auto[0]) == 0x153 && external_msi_ids[0] == 3);
    atomic_store(&worker_pump_active, 1);
    current_irq_vector = 0x53;
    int eoi_before_retry = eoi_count;
    on_interrupt(0, 1, 0, 0, NULL);
    assert(eoi_count == eoi_before_retry + 1);
    assert(atomic_load(&pending_auto[0]) == (0x153 | EXTERNAL_MSI_ACK_PENDING));
    on_interrupt(0, 1, 0, 0, NULL);
    assert(eoi_count == eoi_before_retry + 1);
    assert(retry_external_msi_acks() == 0 && external_msi_ids[0] == 3);
    while (recv(msi_pair[1], packet, sizeof packet, MSG_DONTWAIT) == 16) {}
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    assert(retry_external_msi_acks() == 0);
    assert(recv(msi_pair[1], packet, sizeof packet, 0) == 16);
    assert(packet[0] == 2 && packet[1] == 0 && packet[2] == 0x53 && packet[8] == 3);
    assert(atomic_load(&pending_auto[0]) == 0 && external_msi_ids[0] == 0);
    atomic_store(&worker_pump_active, 0);
    close(msi_pair[1]);
    assert(inject_auto(NULL, 0, 0x51) != 0 && atomic_load(&pending_auto[0]) == 0);
    close(msi_pair[0]); external_msi_fd = -1; external_msi_mode = 0; atomic_store(&external_msi_kernel, 0);
    atomic_store(&worker_pump_stop, 0); atomic_store(&worker_pump_active, 1);
    assert(pthread_create(&worker_pump_thread, NULL, worker_pump_main, NULL) == 0);
    struct timespec worker_delay = {0, 1000000};
    for (unsigned i = 0; i < 1000 && atomic_load(&mock_worker_ticks) < 3; i++) nanosleep(&worker_delay, NULL);
    assert(atomic_load(&mock_worker_ticks) >= 3);
    worker_pump_exit(0, NULL);
    assert(!atomic_load(&worker_pump_active));
    unsigned completed_ticks = atomic_load(&mock_worker_ticks);
    nanosleep(&worker_delay, NULL);
    assert(atomic_load(&mock_worker_ticks) == completed_ticks);
    atomic_store(&worker_pump_stop, 0);
    assert(inject_auto(NULL, 2, 0x51) != 0);
    smp_probe = 0;
    marker_valid = 1;
    hypercall_page = 0;
    on_mode_marker(1, NULL);
    assert(marker_valid == 1); // an AP cannot discard the BSP marker
    on_mode_marker(0, NULL);
    assert(marker_valid == 0); // the BSP still invalidates a stale marker
    hypercall_page = 0x1000;
    on_mode_marker(0, (void *)(uintptr_t)0x1003);
    assert(marker_valid == 1 && marker_mode == 1);
    on_mode_marker(1, NULL);
    assert(marker_valid == 1 && marker_mode == 1);
    smp_probe = 1;
    on_mode_marker(1, (void *)(uintptr_t)0x1002);
    assert(secondary.marker_valid == 1 && secondary.marker_mode == 0);
    assert(marker_valid == 1 && marker_mode == 1);
    marker_transition_during_translation = 1;
    on_mode_marker(0, (void *)(uintptr_t)0x1003);
    assert(!marker_valid && !secondary.marker_valid);
    marker_transition_during_translation = 1;
    on_mode_marker(1, (void *)(uintptr_t)0x1002);
    assert(!marker_valid && !secondary.marker_valid);
    on_mode_marker(0, (void *)(uintptr_t)0x1003);
    on_mode_marker(1, (void *)(uintptr_t)0x1002);
    assert(marker_valid && secondary.marker_valid);
    int consumed_mode, consumed_inferred;
    uint64_t old_epoch = atomic_load(&hypercall_overlay_epoch);
    atomic_fetch_add(&hypercall_overlay_epoch, 1);
    assert(consume_hypercall_mode(0, 0x1000, old_epoch, 0x1006, 1, &consumed_mode, &consumed_inferred) != 0);
    assert(consume_hypercall_mode(1, 0x1000, old_epoch, 0x1006, 1, &consumed_mode, &consumed_inferred) != 0);
    old_epoch++;
    assert(consume_hypercall_mode(0, 0x1000, old_epoch, 0x1006, 0, &consumed_mode, &consumed_inferred) == 0);
    assert(consumed_mode == 1 && !consumed_inferred && !marker_valid);
    assert(consume_hypercall_mode(1, 0x1000, old_epoch, 0x1006, 0, &consumed_mode, &consumed_inferred) == 0);
    assert(consumed_mode == 0 && !consumed_inferred && !secondary.marker_valid);
    assert(consume_hypercall_mode(0, 0x1000, old_epoch, 0x1006, 1, &consumed_mode, &consumed_inferred) == 0);
    assert(consumed_mode == 1 && consumed_inferred);
    marker_valid = secondary.marker_valid = 1;
    on_mode_marker(1, NULL);
    assert(secondary.marker_valid == 0 && marker_valid == 1);
    smp_probe = 0;
    hypercall_page = 0;
    marker_valid = 0;
    uint32_t pm_value = 0; int poweroff = -1;
    assert(gpe0_io(0x40c, 2, 0, &pm_value) && pm_value == 0);
    assert(gpe0_io(0x40e, 2, 0, &pm_value) && pm_value == 0);
    pm_value = 0x35; assert(gpe0_io(0x40e, 1, 1, &pm_value));
    pm_value = 0x24; assert(gpe0_io(0x40f, 1, 1, &pm_value));
    pm_value = 0; assert(gpe0_io(0x40e, 2, 0, &pm_value) && pm_value == 0x2435);
    atomic_store(&hyperv_gpe_status, 0xa5f3);
    pm_value = 0x81; assert(gpe0_io(0x40c, 1, 1, &pm_value));
    pm_value = 0x20; assert(gpe0_io(0x40d, 1, 1, &pm_value));
    pm_value = 0; assert(gpe0_io(0x40c, 2, 0, &pm_value) && pm_value == 0x8572);
    assert(!gpe0_io(0x40d, 2, 0, &pm_value));
    assert(!gpe0_io(0x410, 1, 0, &pm_value));
    assert(!gpe0_io(0x40c, 4, 0, &pm_value));
    atomic_store(&hyperv_gpe_status, 0); atomic_store(&hyperv_gpe_enable, 0);
    hyperv_pm_control = 1;
    assert(pm_control_io(0x404, 2, 0, &pm_value, &poweroff) && pm_value == 1 && !poweroff);
    pm_value = 0x2401; // S4, not the firmware's S5 value.
    assert(pm_control_io(0x404, 2, 1, &pm_value, &poweroff) && !poweroff);
    pm_value = 0x20;
    assert(pm_control_io(0x405, 1, 1, &pm_value, &poweroff) && poweroff);
    pm_value = 0;
    assert(pm_control_io(0x404, 2, 0, &pm_value, &poweroff) && pm_value == 0x2001 && !poweroff);
    assert(!pm_control_io(0x406, 1, 1, &pm_value, &poweroff));
    assert(!pm_control_io(0x405, 2, 1, &pm_value, &poweroff));
    hyperv_pm_control = 1;
    uint64_t ax = 0x2001, dx = 0x404, cs = 0, cr0 = 1;
    reg_rax = &ax; reg_rdx = &dx; reg_cs = &cs; reg_cr0 = &cr0;
    assert(pm_timer_value(0, 0) == 0);
    assert(pm_timer_value(1, 500000000) == 5369317);
    assert(pm_timer_value(1200, 0) == 486704); // 32-bit wrap
    assert(pm_timer_value(UINT64_C(0x100000000), 0) == 0);
    dx = 0x408; ax = UINT64_MAX;
    if (!setjmp(pm_pc_jump)) {
        on_pm_timer_read(0, (void *)(uintptr_t)0x1234);
        assert(!"BSP PM timer read did not advance PC");
    }
    assert((ax >> 32) == 0);
    cs = 3; ax = 7;
    on_pm_timer_read(0, (void *)(uintptr_t)0x1234);
    assert(ax == 7); // user-mode IN must retain the processor's behavior
    cs = 0; dx = 0x409;
    on_pm_timer_read(0, (void *)(uintptr_t)0x1234);
    assert(ax == 7); // other I/O ports pass through
    smp_probe = 1; rdx = 0x408; rax = UINT64_MAX; ap_cs = 0;
    secondary.rax = &rax; secondary.rdx = &rdx; secondary.cs = &ap_cs; secondary.cr0 = &ap_cr0;
    if (!setjmp(pm_pc_jump)) {
        on_pm_timer_read(1, (void *)(uintptr_t)0x1234);
        assert(!"AP PM timer read did not advance PC");
    }
    assert((rax >> 32) == 0);
    firmware_guest = 1; rdx = 0x40e; rax = 0x1234; ap_cs = 0;
    if (!setjmp(pm_pc_jump)) {
        on_pm_in8(1, (void *)(uintptr_t)0x1234);
        assert(!"AP GPE read did not advance PC");
    }
    assert(rax == 0x1200); // 8-bit IN preserves the upper register bits
    rax = 0x77; ap_cs = 3;
    on_pm_in8(1, (void *)(uintptr_t)0x1234);
    assert(rax == 0x77); // user-mode port access is left to the CPU
    guest_mode = 1; high_alias_translation = 1; secondary.rip = &ap_rip; secondary.efer = &efer;
    ap_cr0 = 0x80000001; ap_cs = 0x18; ap_rip = current; rdx = 0x408; expected_next_pc = current + 6;
    if (!setjmp(pm_pc_jump)) {
        on_pm_timer_read(1, &alias);
        assert(!"AP aliased PM timer read did not advance PC");
    }
    rdx = 0x40e; expected_next_pc = current + 7;
    if (!setjmp(pm_pc_jump)) {
        on_pm_in16(1, &alias);
        assert(!"AP aliased GPE read did not advance PC");
    }
    ap_cr0 = 0; ap_cs = 0x900; ap_rip = 0x2c; rdx = 0x40e;
    expected_next_pc = 0x33; rax = 0x5a;
    if (!setjmp(pm_pc_jump)) {
        on_pm_out8(1, &real_site);
        assert(!"segmented AP GPE output did not advance IP");
    }
    rax = 0;
    if (!setjmp(pm_pc_jump)) {
        on_pm_in8(1, &real_site);
        assert(!"segmented AP GPE input did not advance IP");
    }
    assert(rax == 0x5a);
    rax = 0x12345aa5;
    if (!setjmp(pm_pc_jump)) {
        on_pm_real_out16(1, &real_site);
        assert(!"segmented AP GPE word output did not advance IP");
    }
    rax = 0x12340000;
    if (!setjmp(pm_pc_jump)) {
        on_pm_timer_read(1, &real_site);
        assert(!"segmented AP GPE word input did not advance IP");
    }
    assert(rax == 0x12345aa5);
    rax = 0x12345a5a;
    on_pm_out16(1, &real_site); // operand-size override is 32-bit here
    assert(atomic_load(&hyperv_gpe_enable) == 0x5aa5);
    guest_mode = 0; high_alias_translation = 0; ap_cr0 = 1; expected_next_pc = 0x1234;
    ap_cs = 0; firmware_guest = 0;
    secondary = (struct secondary_registers){0};
    smp_probe = 0; dx = 0x404; ax = 0x2001;
    shutdown_request_mode = 1;
    if (!setjmp(pm_pc_jump)) on_pm_out16(0, (void *)(uintptr_t)0x1234);
    shutdown_request_mode = 0;
    assert(pm_poweroff_log == 1); // notification must precede a non-returning PC change
    reg_rax = reg_rdx = reg_cs = reg_cr0 = NULL;
    hyperv_pm_control = 1;
    assert(idle_wait_ms(0, 0, 0, 0, 0, 0) == 0);
    assert(idle_wait_ms(100000000, 0, 0, 0, 0, 0) == 10);
    assert(idle_wait_ms(2500001, 0, 0, 0, 0, 0) == 3);
    assert(idle_wait_ms(100000000, 1, 1, 1, 100, 200) == 0);
    assert(idle_wait_ms(100000000, 1, 0, 0, 100, 200) == 0);
    assert(idle_wait_ms(100000000, 1, 0, 1, 100, 100) == 0);
    assert(idle_wait_ms(100000000, 1, 0, 1, 100, 101) == 1);
    assert(idle_wait_ms(100000000, 1, 0, 1, 100, 20101) == 3);
    assert(idle_wait_ms(2000000, 1, 0, 1, 0, UINT64_MAX) == 2);
    firmware_sec_mode = 1; guest_mode = 1;
    assert(validate(NULL, 0x3fff000, 4096) == 0);
    assert(validate(NULL, 0x4000000, 1) != 0);
    assert(validate(NULL, 0xa0000, 1) != 0);
    firmware_ram256 = 1;
    assert(validate(NULL, 0xffff000, 4096) == 0);
    assert(validate(NULL, 0x10000000, 1) != 0);
    assert(validate(NULL, 0xa0000, 1) != 0);
    firmware_ram256 = 0; firmware_ram2048 = 1;
    assert(validate(NULL, 0x7ffff000, 4096) == 0);
    assert(validate(NULL, 0x80000000, 1) != 0);
    assert(validate(NULL, 0x3ffff000, 8192) == 0);
    assert(validate(NULL, 0xa0000, 1) != 0);
    firmware_ram2048 = 0; firmware_ram3072 = 1;
    assert(validate(NULL, UINT64_C(0xbffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0xbffff000), 4097) != 0);
    assert(validate(NULL, UINT64_C(0xc0000000), 1) != 0);
    assert(validate(NULL, UINT64_C(0x7ffff000), 8192) == 0);
    assert(validate(NULL, 0xa0000, 1) != 0);
    firmware_ram3072 = 0; firmware_ram4096 = 1;
    assert(validate(NULL, UINT64_C(0xbffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0xc0000000), 1) != 0);
    assert(validate(NULL, UINT64_C(0xfffff000), 8192) != 0);
    assert(validate(NULL, UINT64_C(0x100000000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x13ffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x13ffff000), 4097) != 0);
    assert(validate(NULL, UINT64_C(0x140000000), 1) != 0);
    firmware_ram4096 = 0; firmware_ram3072 = 1; firmware_q35_split_ram = 1;
    assert(validate(NULL, UINT64_C(0x7ffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x80000000), 1) != 0);
    assert(validate(NULL, UINT64_C(0xb0000000), 1) != 0);
    assert(validate(NULL, UINT64_C(0x100000000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x13ffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x140000000), 1) != 0);
    firmware_ram3072 = 0; firmware_ram4096 = 1;
    assert(validate(NULL, UINT64_C(0x17ffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x17ffff000), 4097) != 0);
    assert(validate(NULL, UINT64_C(0x180000000), 1) != 0);
    firmware_ram4096 = 0; firmware_ram6144 = 1;
    assert(validate(NULL, UINT64_C(0x7ffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x80000000), 1) != 0);
    assert(validate(NULL, UINT64_C(0x100000000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x1fffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x1fffff000), 4097) != 0);
    assert(validate(NULL, UINT64_C(0x200000000), 1) != 0);
    firmware_ram6144 = 0; firmware_ram8192 = 1;
    assert(validate(NULL, UINT64_C(0x7ffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x80000000), 1) != 0);
    assert(validate(NULL, UINT64_C(0x100000000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x1fffff000), 8192) == 0);
    assert(validate(NULL, UINT64_C(0x27ffff000), 4096) == 0);
    assert(validate(NULL, UINT64_C(0x27ffff000), 4097) != 0);
    assert(validate(NULL, UINT64_C(0x280000000), 1) != 0);
    firmware_q35_split_ram = 0;
    firmware_sec_mode = 0; guest_mode = 0; firmware_ram8192 = 0;
    // AP work wakes an active BSP wait, coalesces, and leaves no stale wake.
    assert(init_ap_wake() == 0);
    GuestNetwork sleeping = {.fd = -1};
    assert(request_ap_wake() == 0 && request_ap_wake() == 0);
    assert(wait_network(&sleeping, 0) == 1);
    assert(wait_network(&sleeping, 0) == 0);
    pid_t wake_child = fork();
    assert(wake_child >= 0);
    if (wake_child == 0) {
        struct timespec delay = {0, 20000000};
        nanosleep(&delay, NULL);
        _exit(request_ap_wake() == 0 ? 0 : 1);
    }
    assert(wait_network(&sleeping, 1000) == 1);
    int wake_status;
    assert(waitpid(wake_child, &wake_status, 0) == wake_child && WIFEXITED(wake_status) && WEXITSTATUS(wake_status) == 0);
    assert(wait_network(&sleeping, 0) == 0);
    // A full pipe still represents pending work and never blocks the AP.
    for (unsigned i = 0; i < 100000; i++) assert(request_ap_wake() == 0);
    assert(wait_network(&sleeping, 0) == 1);
    close(ap_wake_pipe[0]); close(ap_wake_pipe[1]);
    ap_wake_pipe[0] = ap_wake_pipe[1] = -1;
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    int small = 4096;
    assert(setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small) == 0);
    assert(fcntl(fd[0], F_SETFL, O_NONBLOCK) == 0);
    assert(fcntl(fd[1], F_SETFL, O_NONBLOCK) == 0);
    GuestNetwork n = {.fd = fd[0], .active = 1};
    assert(wait_network(&n, 0) == 0); // an empty transmit queue must not poll POLLOUT
    uint8_t frame[60], output[POUF_PARTITION_MAX_FRAME], wire[64];
    size_t size = 999;
    // An idle runner must not synthesize test traffic without the probe flag.
    idle_pump_mode = 1; idle_callback_active = 1; idle_ready_callbacks = 3;
    idle_ready_start_ns = 1; last_pump_ns = INT64_C(500000001);
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_AGAIN && size == 999 && !idle_frame_sent);
    idle_arp_probe = 1;
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_OK && size == 60 && idle_frame_sent);
    assert(output[12] == 0x08 && output[13] == 0x06 && output[21] == 1);
    idle_arp_probe = 0; idle_pump_mode = 0; idle_callback_active = 0;
    idle_frame_sent = 0; idle_ready_callbacks = 0; idle_ready_start_ns = 0; last_pump_ns = 0;
    memset(frame, 0x5a, sizeof frame);
    assert(net_send(&n, frame, sizeof frame) == POUF_IO_OK);
    assert(recv(fd[1], wire, sizeof wire, 0) == (ssize_t)sizeof wire);
    assert(wire[0] == 0 && wire[1] == 0 && wire[2] == 0 && wire[3] == sizeof frame);
    assert(memcmp(wire + 4, frame, sizeof frame) == 0);
    size = 999;
    assert(send(fd[1], wire, 2, 0) == 2);
    assert(wait_network(&n, 0) == 1); // even a partial frame wakes the owner
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_AGAIN && size == 999);
    assert(wait_network(&n, 0) == 0);
    assert(send(fd[1], wire + 2, 22, 0) == 22);
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_AGAIN && size == 999);
    assert(send(fd[1], wire + 24, 40, 0) == 40);
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_OK && size == sizeof frame);
    assert(memcmp(output, frame, size) == 0);
    // Version 2 carries a full MTU 802.1Q frame in both directions.
    uint8_t tagged[POUF_PARTITION_MAX_FRAME] = {0};
    uint8_t tagged_wire[POUF_PARTITION_MAX_FRAME + 4];
    tagged[12] = 0x81; tagged[13] = 0x00; tagged[16] = 0x08;
    assert(net_send(&n, tagged, sizeof tagged) == POUF_IO_OK);
    assert(recv(fd[1], tagged_wire, sizeof tagged_wire, MSG_WAITALL) == (ssize_t)sizeof tagged_wire);
    assert(tagged_wire[0] == 0 && tagged_wire[1] == 0 && tagged_wire[2] == (sizeof tagged >> 8) && tagged_wire[3] == (sizeof tagged & 0xff));
    assert(memcmp(tagged_wire + 4, tagged, sizeof tagged) == 0);
    assert(send(fd[1], tagged_wire, sizeof tagged_wire, 0) == (ssize_t)sizeof tagged_wire);
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_OK && size == sizeof tagged);
    assert(memcmp(output, tagged, size) == 0);
    // A version-1 receiver cannot return a 1518-byte VLAN frame. It must
    // discard it, even when the body arrives over more than one call.
    memset(output, 0xa5, sizeof output);
    size = 999;
    assert(send(fd[1], tagged_wire, 104, 0) == 104);
    assert(net_receive(&n, output, POUF_PARTITION_MAX_FRAME_V1, &size) == POUF_IO_AGAIN && size == 999 && !n.failed);
    assert(send(fd[1], tagged_wire + 104, sizeof tagged_wire - 104, 0) == (ssize_t)(sizeof tagged_wire - 104));
    assert(net_receive(&n, output, POUF_PARTITION_MAX_FRAME_V1, &size) == POUF_IO_AGAIN && size == 999 && !n.failed);
    for (size_t i = 0; i < sizeof output; i++) assert(output[i] == 0xa5);
    assert(send(fd[1], wire, sizeof wire, 0) == (ssize_t)sizeof wire);
    assert(net_receive(&n, output, POUF_PARTITION_MAX_FRAME_V1, &size) == POUF_IO_OK && size == sizeof frame);
    assert(memcmp(output, frame, size) == 0);
    // Discard an oversized frame across partial nonblocking reads, then
    // deliver the next valid frame without faulting or losing framing.
    uint8_t jumbo_header[] = {0, 0, 0x23, 0x28}; // 9000 bytes.
    uint8_t jumbo_part[1000] = {0};
    assert(send(fd[1], jumbo_header, sizeof jumbo_header, 0) == (ssize_t)sizeof jumbo_header);
    size = 999;
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_AGAIN && size == 999);
    for (int i = 0; i < 9; i++) {
        assert(send(fd[1], jumbo_part, sizeof jumbo_part, 0) == (ssize_t)sizeof jumbo_part);
        assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_AGAIN && size == 999 && !n.failed);
    }
    assert(send(fd[1], wire, sizeof wire, 0) == (ssize_t)sizeof wire);
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_OK && size == sizeof frame);
    assert(memcmp(output, frame, size) == 0);
    tagged_wire[4 + 12] = 0x08; tagged_wire[4 + 13] = 0x00;
    assert(send(fd[1], tagged_wire, sizeof tagged_wire, 0) == (ssize_t)sizeof tagged_wire);
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_AGAIN && !n.failed);
    assert(send(fd[1], wire, sizeof wire, 0) == (ssize_t)sizeof wire);
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_OK && size == sizeof frame);
    // A frame arriving while the owner waits must wake it, without waiting for
    // the timeout. The child writes a whole framed packet after a short delay.
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        struct timespec delay = {0, 20000000};
        nanosleep(&delay, NULL);
        _exit(send(fd[1], wire, sizeof wire, 0) == (ssize_t)sizeof wire ? 0 : 1);
    }
    assert(wait_network(&n, 1000) == 1);
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(net_receive(&n, output, sizeof output, &size) == POUF_IO_OK && size == sizeof frame);
    assert(memcmp(output, frame, size) == 0);
    // A full stream eventually fills the bounded queue without losing the
    // unaccepted frame. Draining the peer makes the queue writable again.
    unsigned accepted = 0;
    while (accepted < 10000) {
        int rc = net_send(&n, frame, sizeof frame);
        if (rc == POUF_IO_AGAIN) break;
        assert(rc == POUF_IO_OK); accepted++;
    }
    assert(accepted > 0 && accepted < 10000 && n.count == 32);
    assert(wait_network(&n, 0) == 0);
    guest_net = n;
    assert(net_close(&guest_net) == 0 && !guest_net.active && guest_net.count == 32);
    size_t drained = 0;
    drain_test_frames(fd[1], &drained);
    // Reopening a channel reuses the stream, including any accepted frames.
    void *network_lease = NULL;
    assert(net_open(NULL, &network_lease) == 0 && network_lease == &guest_net);
    assert(wait_network(&guest_net, 0) == 1); // queued transmit can progress again
    assert(net_send(&guest_net, frame, sizeof frame) == POUF_IO_OK);
    // Releasing a lease cannot silently discard queued frames.
    while (guest_net.count) {
        drain_test_frames(fd[1], &drained);
        assert(flush_network(&guest_net) == 0);
    }
    assert(net_close(&guest_net) == 0 && !guest_net.active);
    drain_test_frames(fd[1], &drained);
    assert(drained == (accepted + 1) * sizeof wire);
    close(fd[0]); close(fd[1]);
    // A receive already started before channel close must not be delivered
    // to the new lease, whether its header or body was incomplete.
    for (size_t prefix = 2; prefix <= 5; prefix += 3) {
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
        assert(fcntl(fd[0], F_SETFL, O_NONBLOCK) == 0);
        guest_net = (GuestNetwork){.fd = fd[0], .active = 1};
        assert(send(fd[1], wire, prefix, 0) == (ssize_t)prefix);
        size = 999;
        assert(net_receive(&guest_net, output, sizeof output, &size) == POUF_IO_AGAIN);
        assert(net_close(&guest_net) == 0);
        network_lease = NULL;
        assert(net_open(NULL, &network_lease) == 0 && network_lease == &guest_net);
        assert(send(fd[1], wire + prefix, sizeof wire - prefix, 0) == (ssize_t)(sizeof wire - prefix));
        assert(net_receive(&guest_net, output, sizeof output, &size) == POUF_IO_AGAIN && size == 999);
        assert(send(fd[1], wire, sizeof wire, 0) == (ssize_t)sizeof wire);
        assert(net_receive(&guest_net, output, sizeof output, &size) == POUF_IO_OK && size == sizeof frame);
        assert(memcmp(output, frame, size) == 0);
        assert(net_close(&guest_net) == 0);
        close(fd[0]); close(fd[1]);
    }
    // Detect peer loss even when the service cannot call net_receive().
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    GuestNetwork disconnected = {.fd = fd[0], .active = 1};
    close(fd[1]);
    assert(wait_network(&disconnected, 0) == -1);
    guest_net = disconnected;
    atomic_store(&partition, 123);
    pump_failed = 0;
    guest_idle_with_pump(0, idle_pump_noop);
    assert(pump_failed && strcmp(failure_output, "pouf VMBus probe failed: network readiness poll\n") == 0);
    atomic_store(&partition, 0);
    pump_failed = 0;
    guest_net = (GuestNetwork){.fd = -1};
    close(fd[0]);
    // A stale local descriptor must also fail rather than appear ready.
    assert(wait_network(&disconnected, 0) == -1);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    assert(fcntl(fd[0], F_SETFL, O_NONBLOCK) == 0);
    GuestNetwork invalid = {.fd = fd[0], .active = 1};
    uint8_t oversized[] = {0, 1, 0, 0}; // Exceeds the stream protocol limit.
    assert(send(fd[1], oversized, sizeof oversized, 0) == (ssize_t)sizeof oversized);
    size = 999;
    assert(net_receive(&invalid, output, sizeof output, &size) == -1 && invalid.failed && size == 999);
    close(fd[0]); close(fd[1]);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    assert(fcntl(fd[0], F_SETFL, O_NONBLOCK) == 0);
    GuestNetwork shrinking = {.fd = fd[0], .active = 1};
    assert(send(fd[1], wire, 5, 0) == 5);
    assert(net_receive(&shrinking, output, sizeof output, &size) == POUF_IO_AGAIN);
    assert(net_receive(&shrinking, output, 14, &size) == -1 && shrinking.failed);
    close(fd[0]); close(fd[1]);

    char path[] = "/tmp/pouf-stor-test-XXXXXX";
    int diskfd = mkstemp(path);
    assert(diskfd >= 0 && ftruncate(diskfd, 4096) == 0);
    assert(close(diskfd) == 0);
    char linkpath[128];
    assert(snprintf(linkpath, sizeof linkpath, "%s-link", path) > 0);
    assert(symlink(path, linkpath) == 0 && setenv("POUF_BOOT_HYPERV_DISK", linkpath, 1) == 0);
    void *lease = NULL; int64_t capacity = 0; uint32_t readonly = 9;
    assert(disk_open(NULL, &lease, &capacity, &readonly) == -1 && lease == NULL);
    assert(unlink(linkpath) == 0 && setenv("POUF_BOOT_HYPERV_DISK", path, 1) == 0);
    assert(setenv("POUF_BOOT_HYPERV_DISK_DISCARD", "0", 1) == 0);
    assert(disk_open(NULL, &lease, &capacity, &readonly) == 0 && capacity == 4096 && readonly == 0);
    assert(!disk_discard_supported(lease) && disk_discard(lease, 0, 512) == -1);
    assert(disk_open(NULL, &lease, &capacity, &readonly) == -1);
    char resourcePath[] = "/tmp/pouf-resource-test-XXXXXX";
    int resourcefd = mkstemp(resourcePath);
    assert(resourcefd >= 0 && ftruncate(resourcefd, 8192) == 0 && close(resourcefd) == 0);
    assert(setenv("POUF_BOOT_HYPERV_RESOURCE", resourcePath, 1) == 0);
    assert(setenv("POUF_BOOT_HYPERV_RESOURCE_DISCARD", "1", 1) == 0);
    void *resourceLease = NULL; int64_t resourceCapacity = 0; uint32_t resourceReadonly = 9;
    assert(resource_open(NULL, &resourceLease, &resourceCapacity, &resourceReadonly) == 0);
    assert(resourceLease != lease && resourceCapacity == 8192 && resourceReadonly == 0);
    assert(disk_write(resourceLease, 1024, frame, sizeof frame) == 0);
    memset(output, 0, sizeof frame);
    assert(disk_read(lease, 1024, output, sizeof frame) == 0);
    for (size_t i = 0; i < sizeof frame; i++) assert(output[i] == 0);
    assert(disk_close(resourceLease) == 0);
    assert(resource_open(NULL, &resourceLease, &resourceCapacity, &resourceReadonly) == 0);
    assert(disk_read(resourceLease, 1024, output, sizeof frame) == 0 && memcmp(output, frame, sizeof frame) == 0);
    assert(disk_discard_supported(resourceLease));
    assert(disk_discard(resourceLease, 1, 512) == -1);
    assert(disk_discard(resourceLease, 8192, 512) == -1);
    if (disk_discard(resourceLease, 1024, 512) == 0) {
        memset(output, 0xff, sizeof frame);
        assert(disk_read(resourceLease, 1024, output, sizeof frame) == 0);
        for (size_t i = 0; i < sizeof frame; i++) assert(output[i] == 0);
    } else {
        assert(errno == EOPNOTSUPP || errno == ENOSYS || errno == EINVAL);
    }
    assert(disk_close(resourceLease) == 0 && close(guest_resource.fd) == 0 && unlink(resourcePath) == 0);
    assert(disk_write(lease, 512, frame, sizeof frame) == 0);
    memset(output, 0, sizeof frame);
    assert(disk_read(lease, 512, output, sizeof frame) == 0 && memcmp(output, frame, sizeof frame) == 0);
    assert(disk_read(lease, -1, output, sizeof frame) == -1);
    assert(disk_write(lease, 4095, frame, sizeof frame) == -1);
    assert(disk_flush(lease) == 0 && disk_close(lease) == 0);
    assert(disk_read(lease, 512, output, sizeof frame) == -1);
    assert(disk_open(NULL, &lease, &capacity, &readonly) == 0);
    memset(output, 0, sizeof frame);
    assert(disk_read(lease, 512, output, sizeof frame) == 0 && memcmp(output, frame, sizeof frame) == 0);
    assert(disk_close(lease) == 0 && close(guest_disk.fd) == 0 && unlink(path) == 0);

    char opticalPath[] = "/tmp/pouf-optical-test-XXXXXX";
    int opticalfd = mkstemp(opticalPath);
    assert(opticalfd >= 0 && ftruncate(opticalfd, 4096) == 0);
    assert(pwrite(opticalfd, frame, sizeof frame, 2048) == (ssize_t)sizeof frame);
    assert(close(opticalfd) == 0 && setenv("POUF_BOOT_HYPERV_OPTICAL", opticalPath, 1) == 0);
    lease = NULL; readonly = 0; capacity = 0;
    assert(optical_open(NULL, &lease, &capacity, &readonly) == 0 && capacity == 4096 && readonly == 1);
    memset(output, 0, sizeof frame);
    assert(optical_read(lease, 2048, output, sizeof frame) == 0 && memcmp(output, frame, sizeof frame) == 0);
    assert(optical_read(lease, 4095, output, sizeof frame) == -1);
    assert(optical_write(lease, 0, frame, sizeof frame) == -1);
    assert(optical_flush(lease) == 0 && optical_close(lease) == 0);
    assert(optical_read(lease, 0, output, sizeof frame) == -1);
    assert(optical_open(NULL, &lease, &capacity, &readonly) == 0 && optical_close(lease) == 0);
    assert(close(guest_optical.fd) == 0 && unlink(opticalPath) == 0);

    assert(setenv("POUF_BOOT_HYPERV_KVP_KEY", "test-key!", 1) == 0);
    assert(setenv("POUF_BOOT_HYPERV_KVP_VALUE", "value", 1) == 0);
    partition = 123; kvp_probe_mode = 1; kvp_active_logged = 0;
    assert(kvp_probe_step() == 0 && probe_begins == 0);
    kvp_active_logged = 1;
    for (int i = 0; i < 10; i++) assert(kvp_probe_step() == 0);
    assert(kvp_probe_stage == 4 && probe_begins == 2 && probe_polls == 4 && probe_complete_log == 1);
    kvp_probe_stage = 0; probe_begins = probe_polls = probe_fail = 0;
    assert(kvp_probe_step() == 0 && probe_begins == 1);
    probe_fail = 1;
    assert(kvp_probe_step() == -1 && kvp_probe_stage == 1 && probe_complete_log == 1);
    return 0;
}
