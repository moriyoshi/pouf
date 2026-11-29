/* Socket backpressure regression for the private ARM64 NetVSP bridge. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include "arm64_hvc_tcg_probe.c"

void qemu_plugin_outs(const char *unused) { (void)unused; }

int main(void) {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    int buffer_size = 4096;
    assert(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &buffer_size, sizeof buffer_size) == 0);
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(sockets[i], F_GETFL);
        assert(flags >= 0 && fcntl(sockets[i], F_SETFL, flags | O_NONBLOCK) == 0);
    }
    net.fd = sockets[0]; net.active = 1;
    uint8_t expected[32 * (1514 + 4)], actual[sizeof expected], frame[1514];
    size_t expected_size = 0, actual_size = 0;
    memset(frame, 0x5a, sizeof frame);
    for (unsigned sequence = 0; sequence < 32 && !atomic_load(&wake_tx_pending); sequence++) {
        frame[14] = sequence;
        assert(net_send(&net, frame, sizeof frame) == POUF_IO_OK);
        expected[expected_size++] = 0; expected[expected_size++] = 0;
        expected[expected_size++] = sizeof frame >> 8; expected[expected_size++] = sizeof frame & 0xff;
        memcpy(expected + expected_size, frame, sizeof frame); expected_size += sizeof frame;
    }
    assert(atomic_load(&wake_tx_pending) && net.count > 0);
    /* Closing and reopening a channel retains already accepted output. */
    assert(net_close(&net) == POUF_IO_OK && !net.active);
    void *lease = NULL;
    assert(net_open(NULL, &lease) == POUF_IO_OK && lease == &net);
    for (unsigned attempts = 0; attempts < 1000 && (net.count || actual_size < expected_size); attempts++) {
        ssize_t n = recv(sockets[1], actual + actual_size, sizeof actual - actual_size, 0);
        if (n > 0) actual_size += (size_t)n;
        else assert(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
        assert(net_flush(&net) == 0);
    }
    assert(net.count == 0 && !atomic_load(&wake_tx_pending));
    assert(actual_size == expected_size && memcmp(actual, expected, expected_size) == 0);
    assert(net_close(&net) == POUF_IO_OK);
    close(sockets[0]); close(sockets[1]);
    return 0;
}
