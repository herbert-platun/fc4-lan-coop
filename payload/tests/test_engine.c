#define _GNU_SOURCE
#include "../src/hook_engine.h"
#include "../src/log.h"
#include "../src/platform.h"
#include <pthread.h>
#include <stdio.h>
#include <string.h>

extern char *g_host_capture;
extern size_t g_host_capture_cap, g_host_capture_len;
extern uint64_t t_add(uint64_t, uint64_t);
extern uint64_t t_stack7(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern uint64_t t_rip(void), t_callfirst(uint64_t, uint64_t), t_outer(uint64_t, uint64_t), t_plain(void);
extern double t_dbl(double);

static int fails, checks;
#define CHECK(c, m) do { checks++; if (!(c)) { fails++; fprintf(stderr, "FAIL: %s (%s:%d)\n", m, __FILE__, __LINE__); } } while (0)

static uint8_t *base;
static fc4_hook_def defs[8];
static int nd;

static void mk(const char *name, void *fn, const char *args, char ret, unsigned stolen, unsigned nfix, int fo, int fe) {
    fc4_hook_def *d = &defs[nd++];
    memset(d, 0, sizeof *d);
    d->name = name; d->rva = (uint32_t)((uint8_t *)fn - base); d->args = args; d->ret = ret;
    d->stolen = (uint8_t)stolen; d->nfix = (uint8_t)nfix; d->enabled = 1;
    d->fix_off[0] = (uint8_t)fo; d->fix_end[0] = (uint8_t)fe;
    memcpy(d->orig, fn, stolen);
}

static void *worker(void *a) {
    (void)a;
    for (uint64_t i = 0; i < 20000; i++) if (t_add(i, 1) != i + 1) { fails++; break; }
    return NULL;
}

int main(void) {
    static char cap[1 << 20];
    g_host_capture = cap; g_host_capture_cap = sizeof cap;
    fc4_log_init();
    base = (uint8_t *)((uintptr_t)t_add & ~0xFFFull) - 0x1000;
    mk("t_add", t_add, "xx", 'x', 6, 0, 0, 0);
    mk("t_stack7", t_stack7, "xxxxxx", 'x', 6, 0, 0, 0);
    mk("t_rip", t_rip, "", 'x', 11, 1, 7, 11);
    mk("t_callfirst", t_callfirst, "xx", 'x', 9, 1, 5, 9);
    mk("t_outer", t_outer, "xx", 'x', 6, 0, 0, 0);
    mk("t_dbl", t_dbl, "", 'v', 6, 0, 0, 0);
    mk("t_plain_bad", t_plain, "", 'x', 6, 0, 0, 0);
    defs[6].orig[0] ^= 0xff; /* falsche Originalbytes -> darf nicht installiert werden */

    defs[0].group = "grpA"; defs[1].group = "grpB";
    fc4_engine_cfg dry = { .patch = 0 };
    CHECK(fc4_engine_install(defs, (size_t)nd, base, &dry) == 6, "Trockenlauf zaehlt 6 passende Hooks");
    CHECK(t_add(1, 2) == 3 && fc4_engine_calls(0) == 0, "Trockenlauf patcht nichts");
    fc4_engine_cfg sel = { .patch = 1, .trace = 1 };
    strcpy(sel.groups, ",grpB,");
    CHECK(fc4_engine_install(defs, (size_t)nd, base, &sel) == 1, "Gruppenauswahl: nur grpB");
    CHECK(t_stack7(1, 0, 0, 0, 0, 0, 100) == 101, "ausgewaehlter Hook funktioniert");
    fc4_log_flush();
    CHECK(strstr(cap, "# patch 1 t_stack7"), "Trace-Zeile vor dem Patch");
    CHECK(t_add(5, 6) == 11 && fc4_engine_calls(0) == 0, "nicht ausgewaehlter Hook bleibt aus");
    size_t n = 6; /* Rest: alle Hooks (t_stack7 ist schon gepatcht -> wird abgelehnt) */
    g_host_capture_len = 0; cap[0] = 0;
    n = fc4_engine_install(defs, (size_t)nd, base, NULL);
    CHECK(n == 5, "Vollinstallation: 5 neue (t_stack7 hat schon den Sprung)");
    CHECK(!fc4_engine_is_installed(6), "Hook mit falschen Bytes abgelehnt");

    CHECK(t_add(3, 4) == 7, "t_add Ergebnis");
    CHECK(t_stack7(1, 0, 0, 0, 0, 0, 100) == 101, "Stack-Argument bleibt intakt");
    (void)0;
    CHECK(t_rip() == 0x1122334455667788ull, "rip-relative Umlagerung");
    CHECK(t_callfirst(5, 6) == 11, "call rel32 Umlagerung");
    CHECK(t_outer(10, 20) == 31, "verschachtelte Hooks");
    CHECK(t_dbl(1.5) == 3.0, "xmm0 bleibt erhalten");
    CHECK(t_plain() == 42, "nicht installierter Hook ruft Original");

    fc4_log_flush();
    CHECK(strstr(cap, "> t_add(0x3, 0x4)"), "Log: Aufruf t_add");
    CHECK(strstr(cap, "< t_add = 0x7"), "Log: Rueckgabe t_add");
    CHECK(strstr(cap, "> t_stack7(0x1, 0x0, 0x0, 0x0, 0x0, 0x0)"), "Log: 6 Registerargumente");
    CHECK(strstr(cap, "  > t_callfirst(0x0") || strstr(cap, "  > t_callfirst(0xa"), "Log: Einrueckung bei Verschachtelung");
    CHECK(strstr(cap, "< t_outer = 0x1f"), "Log: Rueckgabe t_outer");
    CHECK(strstr(cap, "> t_dbl("), "Log: void-Hook ohne Rueckgabe");
    CHECK(!strstr(cap, "< t_dbl"), "void-Hook loggt keine Rueckgabe");
    CHECK(strstr(cap, "t_plain_bad uebersprungen"), "Log: Ablehnung begruendet");

    pthread_t th[4];
    for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, worker, NULL);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    CHECK(fc4_engine_calls(0) >= 80000, "Aufrufzaehler ueber Threads");
    fc4_log_flush();
    CHECK(t_add(1, 1) == 2, "t_add nach Stresstest");

    printf("%d/%d Pruefungen ok (Log verworfen: %lu)\n", checks - fails, checks, fc4_log_dropped());
    return fails ? 1 : 0;
}
