/* Linux-Testbackend: erlaubt, Hook-Engine und Log auf dem Entwicklungsrechner zu pruefen. */
#define _GNU_SOURCE
#include "platform.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

char *g_host_capture;       /* optional: Log in Puffer statt stderr (Tests) */
size_t g_host_capture_cap, g_host_capture_len;

void *plat_alloc_exec_near(void *hint, size_t size) {
    long ps = sysconf(_SC_PAGESIZE);
    size = (size + (size_t)ps - 1) & ~((size_t)ps - 1);
    uintptr_t h = (uintptr_t)hint & ~((uintptr_t)ps - 1);
    const uintptr_t step = 0x100000, maxd = 0x40000000;
    for (uintptr_t d = 0; d < maxd; d += step) {
        for (int sgn = 0; sgn < 2; sgn++) {
            if (d == 0 && sgn) continue;
            uintptr_t a = sgn ? h - d : h + d;
            if (a < 0x10000) continue;
            void *p = mmap((void *)a, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (p == (void *)a) return p;
            if (p != MAP_FAILED) munmap(p, size);
        }
    }
    return NULL;
}

int plat_write_code(void *dst, const void *src, size_t n) {
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t a = (uintptr_t)dst & ~((uintptr_t)ps - 1);
    uintptr_t e = ((uintptr_t)dst + n + (size_t)ps - 1) & ~((uintptr_t)ps - 1);
    if (mprotect((void *)a, e - a, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return -1;
    memcpy(dst, src, n);
    __builtin___clear_cache((char *)dst, (char *)dst + n);
    return 0;
}

int plat_try_read(const void *p, void *buf, size_t n) {
    struct iovec l = { buf, n }, r = { (void *)p, n };
    return process_vm_readv(getpid(), &l, 1, &r, 1, 0) == (ssize_t)n;
}

uint64_t plat_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

uint32_t plat_thread_id(void) { return (uint32_t)syscall(SYS_gettid); }

void plat_log_write(const char *buf, size_t n) {
    if (g_host_capture) {
        size_t room = g_host_capture_cap - 1 - g_host_capture_len;
        if (n > room) n = room;
        memcpy(g_host_capture + g_host_capture_len, buf, n);
        g_host_capture_len += n;
        g_host_capture[g_host_capture_len] = 0;
        return;
    }
    const char *f = getenv("FC4_LOG");
    FILE *fp = f ? fopen(f, "ab") : NULL;
    fwrite(buf, 1, n, fp ? fp : stderr);
    if (fp) fclose(fp);
}

static void *tramp(void *a) {
    void **p = a;
    ((void (*)(void *))p[0])(p[1]);
    return NULL;
}
int plat_thread_start(void (*fn)(void *), void *arg) {
    static void *pack[2];
    pack[0] = (void *)fn; pack[1] = arg;
    pthread_t t;
    if (pthread_create(&t, NULL, tramp, pack)) return -1;
    pthread_detach(t);
    return 0;
}

void plat_sleep_ms(unsigned ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

uint8_t *plat_main_module_base(void) {
    const char *b = getenv("FC4_BASE");
    return b ? (uint8_t *)(uintptr_t)strtoull(b, NULL, 0) : NULL;
}

size_t plat_read_config(char *buf, size_t cap) {
    const char *p = getenv("FC4_CONFIG");
    FILE *f = p ? fopen(p, "rb") : NULL;
    if (!f) return 0;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = 0;
    return n;
}

size_t plat_read_file(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = 0;
    return n;
}

int plat_patch8(void *dst, const void *src8) {
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t a = (uintptr_t)dst & ~((uintptr_t)ps - 1);
    if (mprotect((void *)a, (size_t)ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return -1;
    if (((uintptr_t)dst & 63) <= 56) { uint64_t v; memcpy(&v, src8, 8); __atomic_store_n((uint64_t *)dst, v, __ATOMIC_RELEASE); }
    else memcpy(dst, src8, 8);
    return 0;
}

#include <stdarg.h>
void plat_trace(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* --- UDP fuer die LAN-Discovery (Host-Test; Broadcast-Ziel per $FC4_BCAST, Standard 255.255.255.255) --- */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>

int plat_udp_open(uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { close(fd); return -2; }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}
int plat_udp_broadcast(int fd, uint16_t port, const void *buf, size_t n) {
    const char *ip = getenv("FC4_BCAST");
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    a.sin_addr.s_addr = inet_addr(ip ? ip : "255.255.255.255");
    return (int)sendto(fd, buf, n, 0, (struct sockaddr *)&a, sizeof a);
}
int plat_udp_recv(int fd, void *buf, size_t cap, uint32_t *from_ip) {
    struct sockaddr_in a; socklen_t l = sizeof a;
    ssize_t r = recvfrom(fd, buf, cap, 0, (struct sockaddr *)&a, &l);
    if (r > 0 && from_ip) *from_ip = a.sin_addr.s_addr;
    return (int)r;
}
void plat_udp_close(int fd) { close(fd); }
int plat_udp_sendto(int fd, uint32_t ip_net, uint16_t port, const void *buf, size_t n) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip_net };
    return (int)sendto(fd, buf, n, 0, (struct sockaddr *)&a, sizeof a);
}

void plat_install_crash_log(void) {}

/* --- lokale Stub-Server (Host-Backend, POSIX) --- */
#include <arpa/inet.h>
int plat_tcp_listen(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(fd, 8) < 0) { close(fd); return -2; }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}
int plat_tcp_accept(int lfd) {
    int fd = accept(lfd, NULL, NULL);
    if (fd >= 0) fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}
int plat_tcp_recv(int fd, void *buf, size_t cap) { ssize_t r = recv(fd, buf, cap, 0); return r < 0 ? -1 : (int)r; }
int plat_tcp_send(int fd, const void *buf, size_t n) { ssize_t r = send(fd, buf, n, MSG_NOSIGNAL); return r < 0 ? -1 : (int)r; }
void plat_tcp_close(int fd) { close(fd); }
int plat_udp_recv_from(int fd, void *buf, size_t cap, uint32_t *from_ip, uint16_t *from_port) {
    struct sockaddr_in a; socklen_t l = sizeof a;
    ssize_t r = recvfrom(fd, buf, cap, 0, (struct sockaddr *)&a, &l);
    if (r > 0) { if (from_ip) *from_ip = a.sin_addr.s_addr; if (from_port) *from_port = ntohs(a.sin_port); }
    return (int)r;
}
uint32_t plat_local_ip(void) {
    const char *e = getenv("FC4_LOCAL_IP");
    if (e) return inet_addr(e);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = inet_addr("192.0.2.1") }, b;
    socklen_t l = sizeof b;
    uint32_t ip = 0;
    if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(fd, (struct sockaddr *)&b, &l) == 0) ip = b.sin_addr.s_addr;
    close(fd);
    return ip;
}
