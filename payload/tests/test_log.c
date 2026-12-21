/* Eine haengende Datei-Senke darf den loggenden (Spiel-)Thread nicht aufhalten. */
#include "../src/log.c"
#include <pthread.h>
#include <time.h>
#include <stdlib.h>
#include <sys/stat.h>
static atomic_int g_wr, g_ticks, g_fail_thread;
static atomic_uint g_wr_tid;
static __thread int t_id; static atomic_int g_ids;
uint64_t plat_time_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
uint32_t plat_thread_id(void) { if (!t_id) t_id = atomic_fetch_add(&g_ids, 1) + 1; return (uint32_t)t_id; }
void plat_sleep_ms(unsigned ms) { struct timespec t = { ms / 1000, (long)(ms % 1000) * 1000000L }; nanosleep(&t, NULL); }
void plat_log_write(const char *b, size_t n) { (void)b; (void)n; atomic_store(&g_wr_tid, plat_thread_id()); plat_sleep_ms(600); atomic_fetch_add(&g_wr, 1); }
static void *tr(void *p) { ((void (*)(void *))p)(NULL); return NULL; }
int plat_thread_start(void (*fn)(void *), void *arg) { (void)arg; if (atomic_load(&g_fail_thread)) return -1; pthread_t t; if (pthread_create(&t, NULL, tr, (void *)fn)) return -1; pthread_detach(t); return 0; }
static void tk(void) { atomic_fetch_add(&g_ticks, 1); }
int main(void) {
    int bad = 0;
#define CK(c) do { if (!(c)) { bad++; printf("FEHLER Zeile %d: %s\n", __LINE__, #c); } } while (0)
    unsigned me = plat_thread_id();
    fc4_log_init(); fc4_log_use_inline(); fc4_log_set_tick(tk);
    atomic_store(&g_fail_thread, 1); CK(fc4_log_start_worker() != 0 && atomic_load(&g_inline) == 1);   /* Rueckfall */
    atomic_store(&g_fail_thread, 0); CK(fc4_log_start_worker() == 0);
    uint64_t mx = 0, end = plat_time_ms() + 2500;
    while (plat_time_ms() < end) { uint64_t a = plat_time_ms(); fc4_logf("Zeile"); a = plat_time_ms() - a; if (a > mx) mx = a; plat_sleep_ms(5); }
    CK(mx < 200); CK(atomic_load(&g_wr) >= 2); CK(atomic_load(&g_wr_tid) != me); CK(atomic_load(&g_ticks) >= 1); CK(fc4_log_dropped() == 0);
    { char p[] = "/tmp/fc4logXXXXXX", o[40]; int f = mkstemp(p); close(f); snprintf(o, sizeof o, "%s.old", p); char b[100]; memset(b, 'x', sizeof b); struct stat st;
      for (int i = 0; i < 25; i++) fc4_log_append(p, o, b, sizeof b, 1000);
      CK(stat(p, &st) == 0 && st.st_size == 500); CK(stat(o, &st) == 0 && st.st_size == 1000); unlink(p); unlink(o); }
    printf("test_log: laengster Logaufruf %llu ms, %d Schreibvorgaenge, %d Fehler\n", (unsigned long long)mx, atomic_load(&g_wr), bad);
    return bad != 0;
}
