#include "hot_reload.h"
#include "hook_engine.h"
#include "log.h"
#include "platform.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOT_BUF (56 * 1024)
#define HOT_MAX 128
static const char *g_path;
static uint64_t g_hash, g_last_ms;
static unsigned g_gen;

static int split(char *s, char **tok, int max) {
    int n = 0;
    while (*s && n < max) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) break;
        tok[n++] = s;
        while (*s && *s != ' ' && *s != '\t') s++;
        if (*s) *s++ = 0;
    }
    return n;
}
static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static int parse_csv3(const char *s, uint8_t *o) {
    char *e;
    for (int i = 0; i < 3; i++) {
        long v = strtol(s, &e, 10);
        if (e == s || v < 0 || v > 255) return 0;
        o[i] = (uint8_t)v;
        s = e;
        if (i < 2) { if (*s != ',') return 0; s++; }
    }
    return 1;
}

int fc4_hot_apply_text(char *text) {
    static char names[HOT_MAX][48];
    const char *keep[HOT_MAX];
    size_t nk = 0;
    int applied = 0, errors = 0, off = 0;
    for (char *line = text, *next; line && *line; line = next) {
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        size_t L = strlen(line);
        if (L && line[L - 1] == '\r') line[L - 1] = 0;
        if (!strcmp(line, "OFF")) { off = 1; continue; }
        if (line[0] != 'H' || line[1] != ' ') continue;
        char *t[16];
        int n = split(line, t, 16);
        if (n < 14) { fc4_logf("# hot: Zeile zu kurz (%d Felder)", n); errors++; continue; }
        fc4_hook_def d;
        memset(&d, 0, sizeof d);
        d.name = t[1];
        d.rva = (uint32_t)strtoul(t[2], NULL, 16);
        d.is_plt = (uint8_t)atoi(t[3]);
        d.args = strcmp(t[4], "-") ? t[4] : "";
        d.ret = t[5][0];
        d.limit = (uint16_t)atoi(t[6]);
        d.stolen = (uint8_t)atoi(t[7]);
        d.nfix = (uint8_t)atoi(t[8]);
        d.enabled = 1;
        if (!parse_csv3(t[9], d.fix_off) || !parse_csv3(t[10], d.fix_end) || d.stolen < 5 || d.stolen > FC4_MAX_STEAL || strlen(t[11]) != (size_t)d.stolen * 2 || d.nfix > 3 || !d.ret || strlen(d.args) > 12) {
            fc4_logf("# hot: %s: ungueltige Felder", t[1]); errors++; continue;
        }
        int bad = 0;
        for (unsigned i = 0; i < d.stolen && !bad; i++) { int hi = hexval(t[11][2 * i]), lo = hexval(t[11][2 * i + 1]); if (hi < 0 || lo < 0) bad = 1; else d.orig[i] = (uint8_t)(hi * 16 + lo); }
        if (bad) { fc4_logf("# hot: %s: Originalbytes keine Hexzahl", t[1]); errors++; continue; }
        d.group = strcmp(t[12], "-") ? t[12] : "";
        if (nk < HOT_MAX && strlen(t[1]) < sizeof names[0]) { snprintf(names[nk], sizeof names[nk], "%s", t[1]); keep[nk] = names[nk]; nk++; }
        if (off) continue;
        char msg[96];
        int r = fc4_engine_hot_set(&d, strcmp(t[13], "-") ? t[13] : NULL, msg, sizeof msg);
        if (r > 0) { fc4_logf("# hot: %s %s (rva=0x%x args=%s dump=%s)", t[1], r == 1 ? "installiert" : "aktualisiert", d.rva, d.args[0] ? d.args : "-", t[13]); applied++; }
        else if (r < 0) { fc4_logf("# hot: %s abgelehnt: %s", t[1], msg); errors++; }
    }
    int pruned = fc4_engine_hot_prune(off ? NULL : keep, off ? 0 : nk);
    fc4_logf("# hot: Lauf %u: %d gesetzt, %d abgeschaltet, %d Fehler%s", ++g_gen, applied, pruned, errors, off ? " (OFF)" : "");
    return applied;
}

void fc4_hot_init(const char *path) { g_path = path; g_hash = 0; g_last_ms = 0; }

void fc4_hot_poll(void) {
    static char buf[HOT_BUF];
    static _Atomic int busy;
    if (!g_path) return;
    uint64_t now = plat_time_ms();
    if (now - g_last_ms < 1000) return;
    g_last_ms = now;
    if (atomic_exchange(&busy, 1)) return;   /* nicht reentrant (Log-Tick kann aus Hooks kommen) */
    size_t n = plat_read_file(g_path, buf, sizeof buf);
    if (n) {
        uint64_t h = 1469598103934665603ull;
        for (size_t i = 0; i < n; i++) { h ^= (uint8_t)buf[i]; h *= 1099511628211ull; }
        if (h != g_hash) {
            g_hash = h;
            fc4_logf("# hot: %s geaendert (%zu Bytes), wende an", g_path, n);
            fc4_hot_apply_text(buf);
        }
    }
    atomic_store(&busy, 0);
}
