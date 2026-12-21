#include "log.h"
#include "platform.h"
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#define RING_SLOTS 4096u          /* Zweierpotenz */
#define SLOT_TEXT 232u

typedef struct {
    atomic_uint state;            /* 0 frei, 1 gefuellt */
    unsigned short len;
    char text[SLOT_TEXT];
} slot_t;

static slot_t g_ring[RING_SLOTS];
static atomic_ulong g_head, g_tail, g_dropped;
static atomic_flag g_flushing = ATOMIC_FLAG_INIT;
static atomic_int g_run;

volatile int fc4_stage;          /* Fundstelle des inline-Flush (Wachhund): 1 Flush, 21 UDP, 22 klog, 23 Datei, 3 Tick, 4 LAN, 5 Hot */
static atomic_ulong g_since;      /* Zeitpunkt, seit dem der inline-Flush belegt ist */
static atomic_uint g_owner;       /* Thread-ID des Besitzers */
static atomic_int g_steals;
void fc4_log_init(void) { atomic_store(&g_run, 1); }

static atomic_int g_inline;
static atomic_ulong g_last_flush, g_last_hb;
static atomic_flag g_in_inline = ATOMIC_FLAG_INIT;
void fc4_log_use_inline(void) { atomic_store(&g_inline, 1); }
static void maybe_inline_flush(void);

void fc4_logf(const char *fmt, ...) {
    unsigned long h, t;
    do {
        h = atomic_load_explicit(&g_head, memory_order_acquire);
        t = atomic_load_explicit(&g_tail, memory_order_acquire);
        if (h - t >= RING_SLOTS) { atomic_fetch_add(&g_dropped, 1); return; }
    } while (!atomic_compare_exchange_weak(&g_head, &h, h + 1));
    slot_t *s = &g_ring[h & (RING_SLOTS - 1)];
    uint64_t ms = plat_time_ms();
    int n = snprintf(s->text, SLOT_TEXT, "%llu.%03u T%u ", (unsigned long long)(ms / 1000),
                     (unsigned)(ms % 1000), (unsigned)plat_thread_id());
    if (n < 0) n = 0;
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(s->text + n, SLOT_TEXT - (size_t)n - 1, fmt, ap);
    va_end(ap);
    if (m < 0) m = 0;
    size_t len = (size_t)n + (size_t)m;
    if (len > SLOT_TEXT - 2) len = SLOT_TEXT - 2;
    s->text[len++] = '\n';
    s->len = (unsigned short)len;
    atomic_store_explicit(&s->state, 1, memory_order_release);
    maybe_inline_flush();
}

void fc4_log_flush(void) {
    if (atomic_flag_test_and_set(&g_flushing)) return;
    static char out[4096];
    size_t used = 0;
    for (;;) {
        unsigned long t = atomic_load_explicit(&g_tail, memory_order_acquire);
        unsigned long h = atomic_load_explicit(&g_head, memory_order_acquire);
        if (t == h) break;
        slot_t *s = &g_ring[t & (RING_SLOTS - 1)];
        if (atomic_load_explicit(&s->state, memory_order_acquire) != 1) break;
        if (used + s->len > sizeof out) { plat_log_write(out, used); used = 0; }
        memcpy(out + used, s->text, s->len);
        used += s->len;
        atomic_store_explicit(&s->state, 0, memory_order_release);
        atomic_store_explicit(&g_tail, t + 1, memory_order_release);
    }
    if (used) plat_log_write(out, used);
    atomic_flag_clear(&g_flushing);
}

/* Haengt an die Logdatei an; ab max Bytes wird sie zu old_path (eine alte Fassung bleibt erhalten) und neu begonnen. */
void fc4_log_append(const char *path, const char *old_path, const char *buf, size_t n, long max) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0) return;
    (void)!write(fd, buf, n);
    long end = (long)lseek(fd, 0, SEEK_END);
    close(fd);
    if (end < max) return;
    unlink(old_path);
    if (rename(path, old_path) != 0 && (fd = open(path, O_WRONLY | O_TRUNC, 0666)) >= 0) close(fd);
}

static void (*g_hb)(void);
static void (*g_tick)(void);
void fc4_log_set_tick(void (*cb)(void)) { g_tick = cb; }
void fc4_log_set_heartbeat(void (*cb)(void)) { g_hb = cb; }

static void maybe_inline_flush(void) {
    if (!atomic_load(&g_inline)) return;
    unsigned long now = (unsigned long)plat_time_ms();
    if (now - atomic_load(&g_last_flush) < 250) return;
    if (atomic_flag_test_and_set(&g_in_inline)) {
        /* Wachhund: haengt der Besitzer > 3 s (Verdacht: Log stoppt, Spiel laeuft weiter), uebernimmt ein anderer Thread und meldet die Fundstelle (max. 3 mal) */
        unsigned long since = atomic_load(&g_since);
        if (since && now - since > 3000 && atomic_load(&g_steals) < 3) {
            int k = atomic_fetch_add(&g_steals, 1);
            if (k < 3) {
                static char b[200];
                int n = snprintf(b, sizeof b, "%llu.%03u T%u # WACHHUND: Flush haengt seit %lu ms in Stufe %d (Thread T%u), uebernehme (%d)\n",
                                 (unsigned long long)(now / 1000), (unsigned)(now % 1000), (unsigned)plat_thread_id(), now - since, fc4_stage,
                                 (unsigned)atomic_load(&g_owner), k + 1);
                atomic_store(&g_since, now);
                atomic_flag_clear(&g_flushing);
                if (n > 0) plat_log_write(b, (size_t)n);
                atomic_store(&g_owner, plat_thread_id());
                atomic_store(&g_last_flush, now);
                fc4_stage = 1; fc4_log_flush();
                fc4_stage = 3; if (g_tick) g_tick();
                fc4_stage = 0; atomic_store(&g_since, 0);
                atomic_flag_clear(&g_in_inline);
            }
        }
        return;
    }
    atomic_store(&g_last_flush, now);
    atomic_store(&g_since, now);
    atomic_store(&g_owner, plat_thread_id());
    fc4_stage = 1;
    fc4_log_flush();
    fc4_stage = 3;
    if (g_tick) g_tick();
    if (g_hb && now - atomic_load(&g_last_hb) >= 5000) { atomic_store(&g_last_hb, now); g_hb(); }
    fc4_stage = 0;
    atomic_store(&g_since, 0);
    atomic_flag_clear(&g_in_inline);
}

unsigned long fc4_log_dropped(void) { return atomic_load(&g_dropped); }

static void flusher(void *arg) {
    (void)arg;
    unsigned tick = 0;
    while (atomic_load(&g_run)) {
        fc4_log_flush();
        plat_sleep_ms(100);
        if (g_hb && ++tick >= 50) { tick = 0; g_hb(); }
    }
}

void fc4_log_start_flusher(void) { (void)plat_thread_start(flusher, NULL); }

/* Log-Datei, Tick (LAN, Hot-Reload) und Heartbeat in einem eigenen Thread. Vorher schrieb der Thread, der gerade loggte, also auch der Hauptthread des Spiels
 * (Dateischreiben hing 3,7 s, danach stand der Hauptthread 1,8 s). */
static void worker(void *arg) {
    (void)arg;
    while (atomic_flag_test_and_set(&g_in_inline)) plat_sleep_ms(5);   /* laufenden inline-Flush abwarten; Flag bleibt danach belegt */
    atomic_store(&g_since, 0);
    unsigned k = 0;
    while (atomic_load(&g_run)) {
        fc4_stage = 1; fc4_log_flush();
        if (k % 2 == 0) { fc4_stage = 3; if (g_tick) g_tick(); }
        if (++k % 50 == 0 && g_hb) g_hb();
        fc4_stage = 0;
        plat_sleep_ms(100);
    }
}
int fc4_log_start_worker(void) {
    atomic_store(&g_inline, 0);
    if (plat_thread_start(worker, NULL) == 0) return 0;
    atomic_store(&g_inline, 1);                                        /* Rueckfall: wie bisher */
    return -1;
}
