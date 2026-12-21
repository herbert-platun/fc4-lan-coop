#define _GNU_SOURCE
#include "../src/hook_engine.h"
#include "../src/hot_reload.h"
#include "../src/log.h"
#include "../src/platform.h"
#include <stdio.h>
#include <string.h>

extern char *g_host_capture;
extern size_t g_host_capture_cap, g_host_capture_len;
extern uint64_t t_add(uint64_t, uint64_t);
extern uint64_t t_rip(void);

static int fails, checks;
#define CHECK(c, m) do { checks++; if (!(c)) { fails++; fprintf(stderr, "FAIL: %s (%s:%d)\n", m, __FILE__, __LINE__); } } while (0)

static uint8_t *base;
static char buf[4096];

static uint8_t g_orig_add[16], g_orig_rip[16];
static const char *line_for(const char *name, void *fn, const char *args, unsigned stolen, const char *dump, int flip) {
    static char out[512];
    char hex[64] = {0};
    for (unsigned i = 0; i < stolen; i++) snprintf(hex + 2 * i, 3, "%02x", (fn == (void *)t_add ? g_orig_add : g_orig_rip)[i] ^ (flip && i == 0 ? 0xff : 0));
    snprintf(out, sizeof out, "H %s %x 0 %s x 0 %u 0 0,0,0 0,0,0 %s grpX %s\n", name, (unsigned)((uint8_t *)fn - base), args, stolen, hex, dump);
    return out;
}
static int apply(const char *t) { snprintf(buf, sizeof buf, "# Test\n%s", t); return fc4_hot_apply_text(buf); }

int main(void) {
    static char cap[1 << 20];
    g_host_capture = cap; g_host_capture_cap = sizeof cap;
    fc4_log_init();
    base = (uint8_t *)((uintptr_t)t_add & ~0xFFFull) - 0x1000;
    fc4_engine_cfg cfg = { .patch = 1, .limit = 50 };
    CHECK(fc4_engine_install(NULL, 0, base, &cfg) == 0, "leere statische Liste");
    char t[1024];
    memcpy(g_orig_add, (void *)t_add, 16); memcpy(g_orig_rip, (void *)t_rip, 16);

    snprintf(t, sizeof t, "%s", line_for("hot_add", (void *)t_add, "xx", 6, "-", 0));
    CHECK(apply(t) == 1, "neuer Hot-Hook installiert");
    CHECK(t_add(2, 3) == 5, "Funktion laeuft mit Hot-Hook korrekt");
    fc4_log_flush();
    CHECK(strstr(cap, "> hot_add(0x2, 0x3)"), "Aufruf wird geloggt");
    CHECK(strstr(cap, "< hot_add = 0x5"), "Rueckgabe wird geloggt");
    CHECK(fc4_engine_calls(0) == 1, "Zaehler 1");

    CHECK(apply(t) == 0, "unveraenderte Datei: nichts zu tun");
    CHECK(t_add(1, 1) == 2 && fc4_engine_calls(0) == 2, "Hook bleibt aktiv");

    snprintf(t, sizeof t, "%s", line_for("hot_add", (void *)t_add, "x", 6, "0", 0));
    CHECK(apply(t) == 1, "geaenderte Argumente werden uebernommen");
    g_host_capture_len = 0; cap[0] = 0;
    CHECK(t_add(7, 8) == 15, "Funktion nach Aenderung korrekt");
    fc4_log_flush();
    CHECK(strstr(cap, "> hot_add(0x7)") && strstr(cap, "a0 @7"), "neues Argumentformat und Objekt-Dump a0");

    snprintf(t, sizeof t, "%s", line_for("hot_bad", (void *)t_rip, "-", 11, "-", 1));
    CHECK(apply(t) == 0, "falsche Originalbytes werden abgelehnt");
    CHECK(t_rip() == 0x1122334455667788ull, "abgelehnter Hook veraendert nichts");
    fc4_log_flush();
    CHECK(strstr(cap, "hot_bad abgelehnt: Originalbytes passen nicht"), "Ablehnung im Log");
    /* der bad-Lauf entfernt hot_add (nicht in der Liste) */
    unsigned c1 = fc4_engine_calls(0);
    CHECK(t_add(4, 4) == 8 && fc4_engine_calls(0) == c1, "fehlender Eintrag schaltet den Hook ab");
    fc4_log_flush();
    CHECK(strstr(cap, "hot_add abgeschaltet"), "Abschalten im Log");

    snprintf(t, sizeof t, "%s", line_for("hot_add", (void *)t_add, "xx", 6, "-", 0));
    CHECK(apply(t) == 1, "wieder einschalten");
    CHECK(t_add(9, 1) == 10 && fc4_engine_calls(0) == c1 + 1, "wieder aktiv (gleicher Slot)");

    snprintf(t, sizeof t, "OFF\n%s", line_for("hot_add", (void *)t_add, "xx", 6, "-", 0));
    apply(t);
    CHECK(t_add(1, 2) == 3 && fc4_engine_calls(0) == c1 + 1, "OFF schaltet alles ab");

    printf("%d/%d Pruefungen ok\n", checks - fails, checks);
    return fails ? 1 : 0;
}
