/* PS4-Backend fuer ein GoldHEN-Plugin (OpenOrbis-Toolchain + GoldHEN Plugin SDK).
 * Gebaut und gelinkt (siehe Makefile, Ziel `orbis`), aber NICHT auf Hardware getestet.
 * Muster uebernommen aus dem SDK: sceKernelMprotect(VM_PROT_ALL) auf Spielcode und
 * sceKernelMmap(PROT_ALL, MAP_ANON|MAP_PRIVATE) fuer ausfuehrbaren Speicher (Patcher.c, Detour.c). */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <signal.h>
#include "log.h"
#include <orbis/libkernel.h>
#include <orbis/Net.h>
#include "platform.h"
#include "orbis_entry.h"

#define PROT_ALL 7
#define MAP_PRIV_ANON (0x1000 | 0x2)

static void file_note(const char *fmt, ...);
static uint8_t *g_base;
void fc4_orbis_set_base(uint8_t *b) { g_base = b; }
uint8_t *plat_main_module_base(void) { return g_base; }

void *plat_alloc_exec_near(void *hint, size_t size) {
    size = (size + 0x3fff) & ~(size_t)0x3fff;
    uintptr_t h = (uintptr_t)hint;
    /* Hinweisadresse hinter dem Modul; der Kernel darf abweichen, daher Abstand pruefen. */
    for (uintptr_t d = 0x4000000; d < 0x60000000; d += 0x2000000) {
        void *p = (void *)(h + d);
        if (sceKernelMmap(p, size, PROT_ALL, MAP_PRIV_ANON, -1, 0, &p) == 0 && p) {
            uintptr_t a = (uintptr_t)p;
            uintptr_t dist = a > h ? a - h : h - a;
            if (dist < 0x70000000u) {
                /* PS5-Diagnose: Schutz der Zuordnung abfragen und eine Ruecksprung-Funktion ausfuehren (Breadcrumb vorher/nachher) */
                OrbisKernelVirtualQueryInfo qi; memset(&qi, 0, sizeof qi);
                int qr = sceKernelVirtualQuery(p, 0, &qi, sizeof qi);
                file_note("exec-block %p size=0x%zx: query=%d prot=0x%x type=%d", p, size, qr, (unsigned)qi.unk04, (int)qi.unk05);
                int mp = sceKernelMprotect(p, size, PROT_ALL);
                memset(&qi, 0, sizeof qi); qr = sceKernelVirtualQuery(p, 0, &qi, sizeof qi);
                file_note("  nach mprotect(%d): query=%d prot=0x%x", mp, qr, (unsigned)qi.unk04);
                ((volatile uint8_t *)p)[0] = 0xc3;
                file_note("  Ausfuehrungstest: vor Aufruf");
                ((void (*)(void))p)();
                file_note("  Ausfuehrungstest: ok");
                return p;
            }
            sceKernelMunmap(p, size);
        }
    }
    return NULL;
}

int plat_write_code(void *dst, const void *src, size_t n) {
    if (sceKernelMprotect(dst, n, PROT_ALL) != 0) return -1;
    memcpy(dst, src, n);
    return 0;
}

/* Sicheres Lesen ohne Absturz: write() in eine Pipe liefert bei ungueltiger Quelladresse EFAULT. */
int plat_try_read(const void *p, void *buf, size_t n) {
    static int fds[2] = { -1, -1 };
    if ((uintptr_t)p < 0x10000 || n > 512) return 0;
    if (fds[0] < 0 && pipe(fds) != 0) { fds[0] = -1; return 0; }
    if (write(fds[1], p, n) != (ssize_t)n) return 0;
    return read(fds[0], buf, n) == (ssize_t)n;
}

uint64_t plat_time_ms(void) { return sceKernelGetProcessTime() / 1000; }
uint32_t plat_thread_id(void) { return (uint32_t)scePthreadGetthreadid(); }
void plat_sleep_ms(unsigned ms) { sceKernelUsleep(ms * 1000u); }

#ifndef FC4_LOG_PATH
#define FC4_LOG_PATH "/data/fc4_payload.log"
#endif

/* UDP-Log zum Entwicklungs-PC (Ziel per -DFC4_LOG_IP="a.b.c.d", Port 9998). Unabhaengig von Dateirechten
 * und klog-TTY-Umleitung. Fehler werden ignoriert. */
#ifndef FC4_LOG_IP
#ifndef FC4_LOG_IP
#define FC4_LOG_IP ""
#endif
#endif
#ifndef FC4_LOG_PORT
#define FC4_LOG_PORT 9998
#endif
struct fc4_sin { uint8_t len, family; uint16_t port; uint32_t addr; uint8_t zero[8]; };
static int g_us = -2, g_mode;         /* g_mode 0 = libc-Socket, 1 = sceNet */
static struct fc4_sin g_dst;
static int g_udp_diag;
extern int *__error(void);

/* Datei-Notiz (unabhaengig von UDP), nur fuer Diagnose. */
static void file_note(const char *fmt, ...) {
    char b[160];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b - 1, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n > (int)sizeof b - 2) n = (int)sizeof b - 2;
    b[n++] = '\n';
    int fd = open("/data/fc4_early.log", O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd >= 0) { (void)write(fd, b, (size_t)n); close(fd); }
}
static uint32_t parse_ip(const char *s) {
    uint32_t v = 0, part = 0; int dots = 0;
    for (;; s++) {
        if (*s >= '0' && *s <= '9') part = part * 10 + (uint32_t)(*s - '0');
        else { v |= part << (8 * dots); part = 0; if (*s != '.') break; dots++; }
    }
    return v; /* Netzwerk-Bytefolge auf Little-Endian-Host */
}
static void udp_open(void) {
    g_dst.len = sizeof g_dst; g_dst.family = 2;
    g_dst.port = (uint16_t)((FC4_LOG_PORT >> 8) | ((FC4_LOG_PORT & 0xff) << 8));
    g_dst.addr = parse_ip(FC4_LOG_IP);
    g_us = socket(2 /*AF_INET*/, 2 /*SOCK_DGRAM*/, 0);
    file_note("udp: socket() -> %d errno=%d ziel=%s:%d", g_us, g_us < 0 ? *__error() : 0, FC4_LOG_IP, FC4_LOG_PORT);
    g_mode = 0;
    if (g_us < 0) {
        g_us = sceNetSocket("fc4log", 2, 2, 0);
        g_mode = 1;
        file_note("udp: sceNetSocket() -> 0x%x", g_us);
    }
}
static void udp_send(const char *buf, size_t n) {
    if (!FC4_LOG_IP[0]) return;   /* Live-Log per UDP nur mit make LOG_IP=... */
    if (g_us == -2) udp_open();
    if (g_us < 0) return;
    while (n) {
        size_t c = n > 1200 ? 1200 : n;
        long r = g_mode ? sceNetSendto(g_us, buf, c, 0, (const OrbisNetSockaddr *)&g_dst, sizeof g_dst)
                        : sendto(g_us, buf, c, 0, (const struct sockaddr *)&g_dst, sizeof g_dst);
        if (g_udp_diag < 5) { g_udp_diag++; file_note("udp: sendto(%d Bytes) mode=%d -> %ld errno=%d", (int)c, g_mode, r, r < 0 ? *__error() : 0); }
        if (r < 0 && !g_mode && g_udp_diag <= 2) {  /* libc-Weg liefert Fehler: auf sceNet umschalten */
            g_us = sceNetSocket("fc4log", 2, 2, 0); g_mode = 1; file_note("udp: Umschalten auf sceNet -> 0x%x", g_us);
            if (g_us < 0) return;
            continue;
        }
        buf += c; n -= c;
    }
}
void fc4_early_note(const char *fmt, ...) {
    char b[200];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof b - 2) n = (int)sizeof b - 2;
    file_note("%.*s", n, b);
    b[n++] = '\n';
    printf("[FC4] %.*s", n, b);
    udp_send(b, (size_t)n);
}

/* Senken: UDP, Kernel-Log (printf, Zeile fuer Zeile) und Datei auf /data. */
extern volatile int fc4_stage;
void plat_log_write(const char *buf, size_t n) {
    fc4_stage = 21;
    udp_send(buf, n);
    fc4_stage = 22;
    size_t i = 0;
    while (i < n) {
        size_t j = i;
        while (j < n && buf[j] != '\n') j++;
        printf("[FC4] %.*s\n", (int)(j - i), buf + i);
        i = j + 1;
    }
    fc4_stage = 23;
    fc4_log_append(FC4_LOG_PATH, FC4_LOG_PATH ".old", buf, n, 8L << 20);
    fc4_stage = 1;
}

typedef struct { void (*fn)(void *); void *arg; } thr_pack;
static thr_pack g_packs[4]; static unsigned g_pack_n;   /* je Thread ein eigener Platz (zwei Starts kurz nacheinander) */
static void *thr_tramp(void *p) { thr_pack *q = p; q->fn(q->arg); return NULL; }
int plat_thread_start(void (*fn)(void *), void *arg) {
    OrbisPthread t;
    if (g_pack_n >= 4) return -1;
    thr_pack *q = &g_packs[g_pack_n++];
    q->fn = fn; q->arg = arg;
    return scePthreadCreate(&t, NULL, thr_tramp, q, "fc4-log");
}

size_t plat_read_config(char *buf, size_t cap) {
    fc4_early_note("R1 vor open config");
    int fd = open("/data/fc4_config.txt", O_RDONLY);
    fc4_early_note("R2 open -> %d", fd);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return 0;
    buf[n] = 0;
    return (size_t)n;
}

size_t plat_read_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return 0;
    buf[n] = 0;
    return (size_t)n;
}

int plat_patch8(void *dst, const void *src8) {
    if (sceKernelMprotect(dst, 8, PROT_ALL) != 0) return -1;
    if (((uintptr_t)dst & 63) <= 56) {
        uint64_t v; memcpy(&v, src8, 8);
        __atomic_store_n((uint64_t *)dst, v, __ATOMIC_RELEASE);   /* innerhalb einer Cacheline: fuer andere Kerne atomar */
    } else memcpy(dst, src8, 8);
    return 0;
}

void plat_trace(const char *fmt, ...) {
    char b[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    fc4_early_note("%s", b);
}

/* --- UDP fuer die LAN-Discovery (sceNet; ungetestet auf Hardware) --- */
#define FC4_SOL_SOCKET 0xffff
#define FC4_SO_REUSEADDR 0x0004
#define FC4_SO_BROADCAST 0x0020
#define FC4_SO_NBIO 0x1200
int plat_udp_open(uint16_t port) {
    int fd = sceNetSocket("fc4lan", 2 /*AF_INET*/, 2 /*DGRAM*/, 0);
    if (fd < 0) return -1;
    int one = 1;
    sceNetSetsockopt(fd, FC4_SOL_SOCKET, FC4_SO_REUSEADDR, &one, sizeof one);
    sceNetSetsockopt(fd, FC4_SOL_SOCKET, FC4_SO_BROADCAST, &one, sizeof one);
    sceNetSetsockopt(fd, FC4_SOL_SOCKET, FC4_SO_NBIO, &one, sizeof one);
    struct fc4_sin a = { sizeof a, 2, (uint16_t)((port >> 8) | ((port & 0xff) << 8)), 0, {0} };
    if (sceNetBind(fd, (const OrbisNetSockaddr *)&a, sizeof a) < 0) { sceNetSocketClose(fd); return -2; }
    return fd;
}
int plat_udp_broadcast(int fd, uint16_t port, const void *buf, size_t n) {
    struct fc4_sin a = { sizeof a, 2, (uint16_t)((port >> 8) | ((port & 0xff) << 8)), 0xffffffffu, {0} };
    return (int)sceNetSendto(fd, buf, n, 0, (const OrbisNetSockaddr *)&a, sizeof a);
}
int plat_udp_recv(int fd, void *buf, size_t cap, uint32_t *from_ip) {
    struct fc4_sin a; OrbisNetSocklen_t l = sizeof a;
    int r = (int)sceNetRecvfrom(fd, buf, cap, 0, (OrbisNetSockaddr *)&a, &l);
    if (r > 0 && from_ip) *from_ip = a.addr;
    return r;
}
void plat_udp_close(int fd) { sceNetSocketClose(fd); }
int plat_udp_sendto(int fd, uint32_t ip_net, uint16_t port, const void *buf, size_t n) {
    struct fc4_sin a = { sizeof a, 2, (uint16_t)((port >> 8) | ((port & 0xff) << 8)), ip_net, {0} };
    return (int)sceNetSendto(fd, buf, n, 0, (const OrbisNetSockaddr *)&a, sizeof a);
}


/* --- lokale Stub-Server (sceNet) --- */
int plat_tcp_listen(uint16_t port) {
    int fd = sceNetSocket("fc4tcp", 2 /*AF_INET*/, 1 /*STREAM*/, 0);
    if (fd < 0) return -1;
    int one = 1;
    sceNetSetsockopt(fd, FC4_SOL_SOCKET, FC4_SO_REUSEADDR, &one, sizeof one);
    sceNetSetsockopt(fd, FC4_SOL_SOCKET, FC4_SO_NBIO, &one, sizeof one);
    struct fc4_sin a = { sizeof a, 2, (uint16_t)((port >> 8) | ((port & 0xff) << 8)), 0, {0} };
    if (sceNetBind(fd, (const OrbisNetSockaddr *)&a, sizeof a) < 0 || sceNetListen(fd, 8) < 0) { sceNetSocketClose(fd); return -2; }
    return fd;
}
int plat_tcp_accept(int lfd) {
    struct fc4_sin a; OrbisNetSocklen_t l = sizeof a;
    int fd = sceNetAccept(lfd, (OrbisNetSockaddr *)&a, &l);
    if (fd < 0) return -1;
    int one = 1;
    sceNetSetsockopt(fd, FC4_SOL_SOCKET, FC4_SO_NBIO, &one, sizeof one);
    return fd;
}
int plat_tcp_recv(int fd, void *buf, size_t cap) { int r = sceNetRecv(fd, buf, cap, 0); return r < 0 ? -1 : r; }
int plat_tcp_send(int fd, const void *buf, size_t n) { int r = sceNetSend(fd, buf, n, 0); return r < 0 ? -1 : r; }
void plat_tcp_close(int fd) { sceNetSocketClose(fd); }
int plat_udp_recv_from(int fd, void *buf, size_t cap, uint32_t *from_ip, uint16_t *from_port) {
    struct fc4_sin a; OrbisNetSocklen_t l = sizeof a;
    int r = (int)sceNetRecvfrom(fd, buf, cap, 0, (OrbisNetSockaddr *)&a, &l);
    if (r > 0) { if (from_ip) *from_ip = a.addr; if (from_port) *from_port = (uint16_t)((a.port >> 8) | ((a.port & 0xff) << 8)); }
    return r;
}
/* Eigene IPv4: UDP-Socket auf eine Dokumentationsadresse "verbinden" (sendet nichts) und die gewaehlte Quelladresse lesen. */
uint32_t plat_local_ip(void) {
    int fd = sceNetSocket("fc4ip", 2, 2, 0);
    if (fd < 0) return 0;
    struct fc4_sin a = { sizeof a, 2, (uint16_t)((9 >> 8) | ((9 & 0xff) << 8)), 0x010200c0u /* 192.0.2.1 */, {0} }, b;
    OrbisNetSocklen_t l = sizeof b;
    uint32_t ip = 0;
    if (sceNetConnect(fd, (const OrbisNetSockaddr *)&a, sizeof a) >= 0 && sceNetGetsockname(fd, (OrbisNetSockaddr *)&b, &l) >= 0) ip = b.addr;
    sceNetSocketClose(fd);
    return ip;
}

/* Absturz-Protokoll: Signal, Fehleradresse, RIP/RSP und Register in die Log-Senke, danach alten Handler
 * aufrufen bzw. Standardverhalten herstellen. Layout FreeBSD-amd64: ucontext = sigset(16) + mcontext (QWORD-Index:
 * rdi1 rsi2 rdx3 rcx4 r8 5 r9 6 rax7 rbx8 rbp9 r10 10 r11 11 r12-r15 12-15 addr17 err19 rip20 rflags22 rsp23). */
static struct sigaction g_old[32];
static volatile int g_in_crash;
static void crash_handler(int sig, struct __siginfo *si, void *uc) {
    if (!g_in_crash) {
        g_in_crash = 1;
        const uint64_t *m = (const uint64_t *)((const uint8_t *)uc + 16);
        uint64_t b = (uint64_t)(uintptr_t)g_base;
        fc4_logf("# ABSTURZ sig=%d thread=T%u RIP=0x%llx (RVA 0x%llx) RSP=0x%llx addr=0x%llx err=0x%llx", sig, (unsigned)plat_thread_id(),
                 (unsigned long long)m[20], (unsigned long long)(m[20] - b), (unsigned long long)m[23], (unsigned long long)m[17], (unsigned long long)m[19]);
        fc4_logf("# ABSTURZ rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx rbp=%llx r8=%llx r9=%llx",
                 (unsigned long long)m[7], (unsigned long long)m[8], (unsigned long long)m[4], (unsigned long long)m[3], (unsigned long long)m[2],
                 (unsigned long long)m[1], (unsigned long long)m[9], (unsigned long long)m[5], (unsigned long long)m[6]);
        fc4_logf("# ABSTURZ r10=%llx r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx", (unsigned long long)m[10], (unsigned long long)m[11],
                 (unsigned long long)m[12], (unsigned long long)m[13], (unsigned long long)m[14], (unsigned long long)m[15]);
        uint64_t st[12] = {0};
        if (plat_try_read((const void *)(uintptr_t)m[23], st, sizeof st))
            fc4_logf("# ABSTURZ stack: %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx", (unsigned long long)st[0], (unsigned long long)st[1],
                     (unsigned long long)st[2], (unsigned long long)st[3], (unsigned long long)st[4], (unsigned long long)st[5], (unsigned long long)st[6],
                     (unsigned long long)st[7], (unsigned long long)st[8], (unsigned long long)st[9], (unsigned long long)st[10], (unsigned long long)st[11]);
        fc4_log_flush();
    }
    if (sig > 0 && sig < 32) {
        struct sigaction *o = &g_old[sig];
        if (o->__sa_handler.__sa_sigaction != NULL && (uintptr_t)o->__sa_handler.__sa_sigaction != 1) { if (o->sa_flags & 0x40) o->__sa_handler.__sa_sigaction(sig, si, uc); else ((void (*)(int))o->__sa_handler.__sa_sigaction)(sig); return; }
    }
    struct sigaction d; memset(&d, 0, sizeof d);
    sigaction(sig, &d, NULL);   /* Standardverhalten; der Fehler tritt beim Rueckkehr erneut auf */
}
void plat_install_crash_log(void) {
    static const int sigs[] = {11, 10, 4, 8, 6};   /* SEGV, BUS, ILL, FPE, ABRT */
    for (unsigned i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
        struct sigaction a; memset(&a, 0, sizeof a);
        a.__sa_handler.__sa_sigaction = crash_handler;
        a.sa_flags = 0x40;   /* SA_SIGINFO */
        sigaction(sigs[i], &a, &g_old[sigs[i]]);
    }
}
