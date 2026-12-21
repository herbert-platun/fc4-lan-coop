/* Inline-Hook-Engine: ueberschreibt den Funktionsanfang mit `jmp rel32` auf einen Per-Hook-Stub.
 * Der Stub setzt r11d = ID und springt (absolut) nach fc4_hook_common (hook_asm.S). Das Original
 * laeuft ueber einen Trampolin (umgelagerte Anfangsbytes + absoluter Sprung zurueck).
 * Rueckgabewerte werden ueber einen Shadow-Stack je Thread geloggt (Ruecksprungadresse wird auf
 * fc4_ret_thunk umgebogen). Nur Logging: Argumente und Rueckgabe werden nie veraendert. */
#include "hook_engine.h"
#include "log.h"
#include "lan_disc.h"
#include "platform.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOT_SIZE 96u
#define STUB_SIZE 32u
#define SHADOW_THREADS 128u
#define SHADOW_DEPTH 64u

extern void fc4_ret_thunk(void);

typedef struct {
    const fc4_hook_def *def;
    uint8_t *target;
    uint8_t *tramp;
    atomic_uint calls;
    unsigned limit;
    int override_val;   /* 0 = kein Override */
    void *replace;      /* != NULL: Hook ersetzt die Funktion, das Original wird nicht aufgerufen */
    int special;        /* 1 = NpGetState, 2 = NpGetOnlineId, 3 = NpGetNpId (lokale Identitaet), 8 = NpOp_Complete (Zusatzlog) */
    char online_id[17];
    uint8_t installed;
    uint8_t dyn;            /* 1 = zur Laufzeit per Hot-Reload hinzugefuegt */
    uint8_t dump_n;         /* Anzahl Objekt-Dumps (Hot-Reload-Spezifikation) */
    struct { int8_t arg; uint8_t nder; uint16_t der[3]; } dump[3];
} hook_t;

typedef struct { uint64_t ret; uint64_t a[6]; uint32_t id; uint32_t logit; } shadow_ent;
typedef struct {
    atomic_uint tid;
    int busy;
    int depth;
    shadow_ent st[SHADOW_DEPTH];
} shadow_t;

static hook_t g_hooks[FC4_MAX_HOOKS];
static uint8_t *g_base;
static atomic_ulong g_fake_req[16];   /* Request-IDs, deren (echter) Fehler wir durch Erfolg ersetzt haben */
static atomic_uint g_fake_pos;
static size_t g_n, g_static_n;
static shadow_t g_shadow[SHADOW_THREADS];

static shadow_t *get_shadow(void) {
    uint32_t tid = plat_thread_id();
    if (!tid) tid = 1;
    unsigned h = (tid * 2654435761u) >> 25;
    for (unsigned i = 0; i < SHADOW_THREADS; i++) {
        shadow_t *s = &g_shadow[(h + i) % SHADOW_THREADS];
        unsigned cur = atomic_load(&s->tid);
        if (cur == tid) return s;
        if (cur == 0) {
            unsigned exp = 0;
            if (atomic_compare_exchange_strong(&s->tid, &exp, tid)) return s;
            if (exp == tid) return s;
        }
    }
    return NULL;
}

static int fmt_str(char *o, size_t cap, uint64_t v) {
    char t[65];
    if (v < 0x10000 || !plat_try_read((const void *)(uintptr_t)v, t, 64)) return snprintf(o, cap, "0x%llx", (unsigned long long)v);
    size_t n = 0;
    while (n < 64 && t[n]) n++;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)t[i] < 0x20 || (unsigned char)t[i] > 0x7e) return snprintf(o, cap, "0x%llx", (unsigned long long)v);
    if (n == 0) return snprintf(o, cap, "0x%llx", (unsigned long long)v);
    return snprintf(o, cap, "0x%llx\"%.*s\"", (unsigned long long)v, (int)n, t);
}

/* Klassenname eines Spielobjekts ueber vtable+0x10 (Typ-Getter, Klasseninfo+0 = Name); nur wenn vtable im Modul liegt und der Getter im Code. 1 = ok. */
static int obj_class_name(uint64_t obj, char *nb, size_t cap) {
    uint64_t vt = 0, get = 0, nm = 0, b = (uint64_t)(uintptr_t)g_base;
    if (!g_base || obj < 0x10000 || !plat_try_read((const void *)(uintptr_t)obj, &vt, 8)) return 0;
    if (vt < b + 0x3000000u || vt >= b + 0x3400000u) return 0;
    if (!plat_try_read((const void *)(uintptr_t)(vt + 0x10), &get, 8) || get < b || get >= b + 0x3050000u) return 0;
    const void *ci = ((const void *(*)(uint64_t))(uintptr_t)get)(obj);
    if (!ci || !plat_try_read(ci, &nm, 8)) return 0;
    fmt_str(nb, cap, nm);
    return 1;
}
/* getter=1: Klassenname ueber vtable+0x10 (ruft Spielcode! nur fuer Objekte, deren Typ-Getter dort sicher liegt: Storm-Ereignisse).
 * getter=0: nur lesen; vtable als RVA ausgeben (ordnet das Objekt statisch einer Klasse zu). */
static void dump_obj_ex(const char *tag, uint64_t addr, size_t n, int getter) {
    uint64_t q[16] = {0}; char nb[100] = "?";
    if (n > sizeof q) n = sizeof q;
    if (addr < 0x10000 || !plat_try_read((const void *)(uintptr_t)addr, q, n)) { fc4_logf("#   %s @%llx: nicht lesbar", tag, (unsigned long long)addr); return; }
    int has = getter ? obj_class_name(addr, nb, sizeof nb) : 0;
    uint64_t b = (uint64_t)(uintptr_t)g_base;
    if (!has && b && q[0] >= b && q[0] < b + 0x3500000u) snprintf(nb, sizeof nb, "vt=0x%llx", (unsigned long long)(q[0] - b));
    fc4_logf("#   %s @%llx Klasse=%s: %llx %llx %llx %llx %llx %llx %llx %llx", tag, (unsigned long long)addr, (has || nb[0] == 'v') ? nb : "-",
             (unsigned long long)q[0], (unsigned long long)q[1], (unsigned long long)q[2], (unsigned long long)q[3],
             (unsigned long long)q[4], (unsigned long long)q[5], (unsigned long long)q[6], (unsigned long long)q[7]);
}
static void dump_obj(const char *tag, uint64_t addr, size_t n) { dump_obj_ex(tag, addr, n, 0)   /* nie Spielcode aufrufen; vtable-RVA reicht (Absturz CE-34878 nach RequestAddPlayer) */; }

static int fmt_val(char *o, size_t cap, char kind, uint64_t v) {
    switch (kind) {
    case 'd': return snprintf(o, cap, "%d", (int)(int32_t)v);
    case 's': return fmt_str(o, cap, v);
    default:  return snprintf(o, cap, "0x%llx", (unsigned long long)v);
    }
}

/* Ersatz fuer NP-Operationen: entspricht dem Erfolgsabschluss des Spiels (Complete(op, 0) aus 0x5a5840:
 *   [op+0x14] = 0; wenn [op+0x10] <= 1 dann [op+0x10] = 2). Request-Felder wie im Original-Start vorbelegt. */
static void np_op_complete_ok(uint8_t *op) {
    if (!op) return;
    uint64_t init = 0x1ffffffffull;
    memcpy(op + 0x80, &init, 8);
    int32_t zero = 0, st;
    memcpy(op + 0x14, &zero, 4);
    memcpy(&st, op + 0x10, 4);
    if (st <= 1) { st = 2; memcpy(op + 0x10, &st, 4); }
}
static void np_op_avail_start_replacement(uint8_t *op) { np_op_complete_ok(op); if (op) op[0x88] = 1; }
/* Plus-Start: nimmt den im Spiel selbst vorgesehenen Zweig 'Pruefung nicht noetig' (Complete(op,0)); im LAN-Betrieb wird kein Sony-Dienst abgefragt */
static void np_op_plus_start_replacement(uint8_t *op) { np_op_complete_ok(op); }
static void np_op_parental_start_replacement(uint8_t *op) { np_op_complete_ok(op); }
/* CSessionCreatePlatformSpecificSessionOperation (Op vt 0x30c9a30, Start 0x614970): legt per sceNpWebApi eine PSN-Session an
 * (/v1/sessions, Bild session_image.jpg); ohne PSN scheitert sceNpWebApiSendRequest (0x80550003) -> Status 1 -> Spielfehler.
 * LAN-Ersatz: Erfolgsabschluss wie Complete(op,0) aus 0x5a5840 ([op+0x14]=0, [op+0x10]=2), ohne +0x80 anzufassen (dort liegt Op-eigener Zustand). */
static void np_op_platsession_start_replacement(uint8_t *op) {
    if (!op) return;
    int32_t zero = 0, st;
    memcpy(op + 0x14, &zero, 4);
    memcpy(&st, op + 0x10, 4);
    if (st <= 1) { st = 2; memcpy(op + 0x10, &st, 4); }
}

/* Phase 3: RV-Anmeldung vortaeuschen; die Protokollaufrufe selbst scheitern kontrolliert (false) */
/* --- lokale sceNpWebApi-Emulation (nur LAN, webapi_emu=1): kein PSN-Zugriff; Antworten nach Pfad.
 * Spielseitig (0x18195a0/0x18196c0): CreateRequest(ctx, apiGroup, path, method, contentType, &reqId) -> SendRequest(reqId, body, len)
 * -> GetHttpStatusCode(reqId, &status) -> ReadData(reqId, buf, size) bis <= 0 -> DeleteRequest(reqId). */
typedef struct { int64_t id; char path[160]; int method; unsigned pos, len; char body[3600]; } wa_req;
static wa_req g_wa[16];
static char g_wa_self[20];
static _Atomic unsigned g_wa_n;
static unsigned g_wa_log;
static wa_req *wa_find(int64_t id) { for (int i = 0; i < 16; i++) if (g_wa[i].id == id && id) return &g_wa[i]; return NULL; }
static void wa_readstr(uint64_t p, char *o, size_t cap) {
    size_t n = 0;
    if (p) while (n + 1 < cap) { char c; if (!plat_try_read((const void *)(uintptr_t)(p + n), &c, 1) || !c) break; o[n++] = c; }
    o[n] = 0;
}
static uint64_t wa_create_request(uint64_t ctx, uint64_t grp, uint64_t path, uint64_t method, uint64_t ctype, uint64_t out) {
    (void)ctype;
    unsigned n = atomic_fetch_add(&g_wa_n, 1) + 1;
    wa_req *r = &g_wa[n & 15];
    memset(r, 0, sizeof *r);
    char g[64];
    wa_readstr(grp, g, sizeof g);
    wa_readstr(path, r->path, sizeof r->path);
    r->method = (int)method;
    r->id = (int64_t)(((uint64_t)ctx << 32) | n);
    int64_t id = r->id;
    if (out) memcpy((void *)(uintptr_t)out, &id, 8);
    if (g_wa_log < 200) { g_wa_log++; fc4_logf("# WebApi-Emu CreateRequest id=0x%llx grp=%s path=%s method=%d", (unsigned long long)id, g, r->path, r->method); }
    return 0;
}
/* --- PSN-Session/Presence lokal. Die Session-ID traegt die 8 Byte sessionData und die Host-IP selbst ("FC4L-<16 hex>-<8 hex>", < 0x2d Zeichen),
 * damit jede Konsole GET /sessionData ohne Rueckfrage beantworten kann. */
static uint32_t g_wa_ip;
static int g_np_sess;
/* Session-Ops, deren Fehler im LAN-Betrieb wie bisher (np_ops-Ersatz) als Erfolg gelten: anlegen, beitreten, verlassen, aktualisieren.
 * Presence/Daten-Lesen NICHT: deren Verbraucher erwarten bei Erfolg ein Ergebnis. */
static int np_sess_soft_op(uint64_t vt) {
    uint64_t v = vt - (uint64_t)(uintptr_t)g_base;
    return g_np_sess && g_base && (v == 0x30c9a30 || v == 0x30c9c00 || v == 0x30c9c60 || v == 0x30ca150);
}
void fc4_wa_set_self(uint32_t ip_net, const char *name) { g_wa_ip = ip_net; if (name) snprintf(g_wa_self, sizeof g_wa_self, "%.16s", name); }
static size_t wa_presence(char *o, size_t cap, uint32_t ip) {   /* Leser 0x1844d70 / 0x18453a0 (primaryInfo) / 0x18457f0 (incontextInfoList, gameData = Base64) */
    fc4_lan_pres p; memset(&p, 0, sizeof p);
    fc4_lan_pres_get(ip, &p);
#define WA_INFO "{\"onlineStatus\":\"online\",\"platform\":\"PS4\",\"gameTitleInfo\":{\"npTitleId\":\"CUSA00462_00\",\"titleName\":\"Far Cry 4\"},\"gameStatus\":\"%s\",\"gameData\":\"%s\"}"
    int n = snprintf(o, cap, "{\"primaryInfo\":" WA_INFO ",\"incontextInfoList\":[" WA_INFO "]}", p.status, p.data, p.status, p.data);
    return n < 0 ? 0 : (size_t)n >= cap ? cap - 1 : (size_t)n;
}
static int wa_json_str(const uint8_t *b, size_t n, const char *key, char *o, size_t cap) {   /* "key":"wert" aus kurzem JSON-Body */
    size_t kl = strlen(key);
    for (size_t i = 0; i + kl <= n; i++) if (!memcmp(b + i, key, kl)) {
        size_t k = 0;
        for (i += kl; i < n && b[i] != '"' && k + 1 < cap; i++) o[k++] = (char)b[i];
        o[k] = 0;
        return i < n && b[i] == '"';
    }
    return 0;
}
static int wa_session_data(const uint8_t *b, size_t n, uint8_t out[8]) {   /* Teil "Content-Description:session-data" des Multipart-Bodys (0x1846a40) */
    static const char K[] = "Content-Description:session-data", L[] = "Content-Length:";
    for (size_t i = 0; i + sizeof K - 1 < n; i++) {
        if (memcmp(b + i, K, sizeof K - 1)) continue;
        for (size_t j = i; j + sizeof L + 12 < n && j < i + 160; j++) {
            if (memcmp(b + j, L, sizeof L - 1)) continue;
            size_t k = j + sizeof L - 1; unsigned v = 0;
            while (k < n && b[k] >= '0' && b[k] <= '9') v = v * 10 + (unsigned)(b[k++] - '0');
            if (v != 8 || k + 12 > n || memcmp(b + k, "\r\n\r\n", 4)) return 0;
            memcpy(out, b + k + 4, 8);
            return 1;
        }
    }
    return 0;
}
size_t fc4_wa_answer(const char *path, int method, const uint8_t *body, size_t len, char *o, size_t cap) {
    int n = 0;
    if (strstr(path, "friendList")) {
        /* LAN-Peers (Beacon) als Freunde. Schluessel/Struktur aus Parser 0x1843c40/0x1844d70 gelesen; npId = eigenes Format, siehe wa_parse_npid. */
        fc4_lan_peer pe[FC4_LAN_MAX_PEERS];
        size_t np = fc4_lan_table_get(pe, FC4_LAN_MAX_PEERS, plat_time_ms()), k = 0, pos;
        const fc4_lan_peer *sel[3];
        for (size_t i = 0; i < np && k < 3; i++) if (pe[i].name[0] && strcmp(pe[i].name, g_wa_self)) sel[k++] = &pe[i];
        pos = (size_t)snprintf(o, cap, "{\"start\":0,\"size\":%u,\"totalResults\":%u,\"friendList\":[", (unsigned)k, (unsigned)k);
        for (size_t i = 0; i < k; i++) {
            char pr[1000]; wa_presence(pr, sizeof pr, sel[i]->ip);
            pos += (size_t)snprintf(o + pos, cap - pos, "%s{\"onlineId\":\"%s\",\"region\":\"de\",\"npId\":\"FC4LAN:%.16s\",\"avatarUrl\":\"\",\"presence\":%s,"
                "\"personalDetail\":{\"firstName\":\"\",\"lastName\":\"\"}}", i ? "," : "", sel[i]->name, sel[i]->name, pr);
            if (pos >= cap) return (size_t)snprintf(o, cap, "{}");
        }
        n = snprintf(o + pos, cap - pos, "]}");
        return pos + (size_t)n;
    }
    char t[180];
    if (strstr(path, "/presence/gameStatus")) { if (wa_json_str(body, len, "\"gameStatus\":\"", t, sizeof t)) fc4_lan_pres_publish(t, NULL); }
    else if (strstr(path, "/presence/gameData")) { if (wa_json_str(body, len, "\"gameData\":\"", t, sizeof t)) fc4_lan_pres_publish(NULL, t); }
    else if (strstr(path, "/presence?")) {
        const char *u = strstr(path, "/users/"); char nm[20] = ""; size_t k = 0;
        if (u) for (u += 7; *u && *u != '/' && k + 1 < sizeof nm; u++) nm[k++] = *u;
        nm[k] = 0;
        fc4_lan_peer pe[FC4_LAN_MAX_PEERS]; size_t np = fc4_lan_table_get(pe, FC4_LAN_MAX_PEERS, plat_time_ms());
        for (size_t i = 0; i < np; i++) if (!strcmp(pe[i].name, nm)) {
            char pr[1000]; wa_presence(pr, sizeof pr, pe[i].ip);
            n = snprintf(o, cap, "{\"user\":{\"onlineId\":\"%s\"},\"onlineId\":\"%s\",\"region\":\"de\",\"npId\":\"FC4LAN:%s\",\"presence\":%s}", nm, nm, nm, pr);
            return n < 0 || (size_t)n >= cap ? (size_t)snprintf(o, cap, "{}") : (size_t)n;
        }
    } else if (!strncmp(path, "/v1/sessions", 12)) {
        const char *q = path + 12;
        if (*q == '/') q++;
        if (!*q && len) {                                            /* POST /v1/sessions: anlegen */
            uint8_t d[8] = { 0 }; int ok = wa_session_data(body, len, d);
            uint32_t h = (g_wa_ip & 255) << 24 | ((g_wa_ip >> 8) & 255) << 16 | ((g_wa_ip >> 16) & 255) << 8 | g_wa_ip >> 24;
            n = snprintf(o, cap, "{\"sessionId\":\"FC4L-%02x%02x%02x%02x%02x%02x%02x%02x-%08x\"}", d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], h);
            fc4_logf("# WebApi-Emu Session angelegt (sessionData %s): %s", ok ? "gelesen" : "FEHLT", o);
            return (size_t)n;
        }
        if (!strncmp(q, "FC4L-", 5) && strstr(q, "/sessionData") && !len && cap >= 8) {   /* GET sessionData: 8 Byte roh aus der ID */
            for (int i = 0; i < 8; i++) {
                int v = 0;
                for (int k = 0; k < 2; k++) { char c = q[5 + 2 * i + k]; int x = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; if (x < 0) return (size_t)snprintf(o, cap, "{}"); v = v << 4 | x; }
                o[i] = (char)v;
            }
            return 8;
        }
    }
    (void)method;
    return (size_t)snprintf(o, cap, "{}");
}
static uint64_t wa_send_request(uint64_t id, uint64_t body, uint64_t len) {
    wa_req *r = wa_find((int64_t)id);
    if (!r) return 0x80550003u;
    if (body && len && len < 4096 && g_wa_log < 200) {   /* Anfrage-Body (z.B. presence/gameData, Einladungen) lesbar ins Log */
        char tx[480]; size_t n = len < sizeof tx - 1 ? (size_t)len : sizeof tx - 1, k = 0;
        for (; k < n; k++) { char c; if (!plat_try_read((const void *)(uintptr_t)(body + k), &c, 1)) break; tx[k] = (c >= 32 && c < 127) ? c : '.'; }
        tx[k] = 0;
        g_wa_log++;
        fc4_logf("# WebApi-Emu Body id=0x%llx len=%llu: %s", (unsigned long long)id, (unsigned long long)len, tx);
    }
    r->len = (unsigned)fc4_wa_answer(r->path, r->method, (const uint8_t *)(uintptr_t)body, body ? (size_t)len : 0, r->body, sizeof r->body); r->pos = 0;
    if (g_wa_log < 200) { g_wa_log++; fc4_logf("# WebApi-Emu SendRequest id=0x%llx path=%s -> %s", (unsigned long long)id, r->path, strstr(r->path, "/sessionData") ? "(binaer)" : r->body); }
    return 0;
}
static uint64_t wa_status(uint64_t id, uint64_t out) {
    if (!wa_find((int64_t)id)) return 0x80550003u;
    int32_t st = 200;
    if (out) memcpy((void *)(uintptr_t)out, &st, 4);
    return 0;
}
static uint64_t wa_read(uint64_t id, uint64_t buf, uint64_t size) {
    wa_req *r = wa_find((int64_t)id);
    if (!r) return 0x80550003u;
    unsigned left = r->len - r->pos, n = (uint64_t)left < size ? left : (unsigned)size;
    if (n && buf) memcpy((void *)(uintptr_t)buf, r->body + r->pos, n);
    r->pos += n;
    return n;
}
static uint64_t wa_delete(uint64_t id) { wa_req *r = wa_find((int64_t)id); if (r) r->id = 0; return 0; }
static uint64_t wa_hdr_len(uint64_t id, uint64_t name, uint64_t out) { (void)id; (void)name; if (out) { uint64_t z = 0; memcpy((void *)(uintptr_t)out, &z, 8); } return 0; }
static uint64_t wa_hdr_val(void) { return 0; }
/* sceNpWebApiUtilityParseNpId(str, SceNpId*): eigenes npId-Format "FC4LAN:<OnlineId>" -> NpId (data[16], term, dummy[3], opt[8], reserved[8] = 36 Byte) */
static uint64_t wa_parse_npid(uint64_t str, uint64_t out) {
    char t[48]; wa_readstr(str, t, sizeof t);
    if (strncmp(t, "FC4LAN:", 7) != 0 || !out) return 0x80550003u;
    uint8_t id[36]; memset(id, 0, sizeof id);
    strncpy((char *)id, t + 7, 16);
    memcpy((void *)(uintptr_t)out, id, sizeof id);
    return 0;
}
/* gleiche, nicht leere OnlineId (data[16]) in zwei SceNpId. Ohne diesen Ersatz legt der Kontext-Pool (0x1820d30, 4 Plaetze) je Anfrage einen neuen WebApi-Kontext an
 * und ist nach 4 Anfragen voll: Presence und PSN-Session-Operationen scheitern dann mit Status 1. */
static int npid_same(uint64_t a, uint64_t b) {
    char x[16], y[16];
    return a && b && plat_try_read((const void *)(uintptr_t)a, x, 16) && plat_try_read((const void *)(uintptr_t)b, y, 16) && x[0] && !strncmp(x, y, 16);
}
static uint64_t rv_true_replacement(void) { return 1; }
static uint64_t rv_false_replacement(void) { return 0; }


/* Ubisoft-URL auf den lokalen Stub umschreiben. in: "https://host/pfad"; out: "http://<stub>/pfad" (nur Pfad, wenn full=0 -> "http://<stub>"). 1 = umgeschrieben. */
static char g_ubi_stub[40];
static int is_ubi_host(const char *h, size_t n) {
    static const char *const pats[] = { "ubi.com", "ubisoft", "ubiservices", "uplay", "ubi.net", NULL };
    for (size_t k = 0; pats[k]; k++) {
        size_t pl = strlen(pats[k]);
        for (size_t i = 0; i + pl <= n; i++) if (!strncmp(h + i, pats[k], pl)) return 1;
    }
    return 0;
}
static const char *ubi_rewrite(const char *url, int full) {
    static char ring[8][600];
    static _Atomic unsigned ri;
    char in[560];
    if (!g_ubi_stub[0] || !url || !plat_try_read(url, in, 8)) return NULL;
    size_t n = 0;
    while (n < sizeof in - 1) { if (!plat_try_read(url + n, &in[n], 1) || !in[n]) break; n++; }
    in[n] = 0;
    const char *h = NULL;
    if (!strncmp(in, "https://", 8)) h = in + 8; else if (!strncmp(in, "http://", 7)) h = in + 7; else return NULL;
    const char *slash = strchr(h, '/');
    size_t hl = slash ? (size_t)(slash - h) : strlen(h);
    if (!is_ubi_host(h, hl)) return NULL;
    char *o = ring[atomic_fetch_add(&ri, 1) & 7];
    snprintf(o, 600, "http://%s%s", g_ubi_stub, full && slash ? slash : "");
    return o;
}

uint8_t *fc4_hook_pre(uint32_t id, fc4_regs *r, uint64_t *ret_slot);
uint64_t fc4_hook_post(uint64_t rax, uint64_t *rax_slot);

uint8_t *fc4_hook_pre(uint32_t id, fc4_regs *r, uint64_t *ret_slot) {
    hook_t *h = &g_hooks[id];
    shadow_t *s = get_shadow();
    if (!s || s->busy) return h->tramp;
    s->busy = 1;
    unsigned c = atomic_fetch_add(&h->calls, 1) + 1;
    const fc4_hook_def *d = h->def;
    if (h->replace) {   /* Funktion ersetzen: Ersatz laeuft mit den Original-Argumenten und kehrt direkt zum Aufrufer zurueck */
        fc4_logf("> %s(0x%llx) [ersetzt durch lokalen Erfolgsabschluss]", d->name, (unsigned long long)r->rdi);
        s->busy = 0;
        return (uint8_t *)h->replace;
    }
    uint64_t a[6] = { r->rdi, r->rsi, r->rdx, r->rcx, r->r8, r->r9 };
    if (h->special == 13) {   /* Ubisoft-URL umleiten: Connection (url=rsi) bzw. Request (url=rdx) */
        int conn = strcmp(d->name, "sceHttpCreateConnectionWithURL") == 0;
        const char *old_url = (const char *)(uintptr_t)(conn ? r->rsi : r->rdx);
        const char *nu = ubi_rewrite(old_url, !conn);
        if (nu) {
            char dbg[200]; size_t k = 0;
            while (k < sizeof dbg - 1 && plat_try_read(old_url + k, &dbg[k], 1) && dbg[k]) k++;
            dbg[k] = 0;
            fc4_logf("# Ubi-Umleitung %s: %s -> %s", d->name, dbg, nu);
            if (conn) { r->rsi = (uint64_t)(uintptr_t)nu; a[1] = r->rsi; } else { r->rdx = (uint64_t)(uintptr_t)nu; a[2] = r->rdx; }
        }
    }
    if (h->special == 14 && a[0]) {   /* JobLogin/JobPostLogin: Zustand der Future-Objekte, nur lesend */
        static _Atomic unsigned shown14;
        if (atomic_fetch_add(&shown14, 1) < 40) {
            uint64_t fut = 0, fut2 = 0; plat_try_read((const void *)(uintptr_t)(a[0] + 0x148), &fut, 8); plat_try_read((const void *)(uintptr_t)(a[0] + 0x138), &fut2, 8);
            uint64_t q[10] = {0};
            if (fut) for (int i = 0; i < 10; i++) plat_try_read((const void *)(uintptr_t)(fut + 8 * i), &q[i], 8);
            fc4_logf("# %s: job+0x148=0x%llx state=%d | %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx | job+0x138=0x%llx", d->name, (unsigned long long)fut, (int)(q[2] & 0xffffffff),
                (unsigned long long)q[0], (unsigned long long)q[1], (unsigned long long)q[2], (unsigned long long)q[3], (unsigned long long)q[4], (unsigned long long)q[5],
                (unsigned long long)q[6], (unsigned long long)q[7], (unsigned long long)q[8], (unsigned long long)q[9], (unsigned long long)fut2);
        }
    }
    int logit = !h->limit || c <= h->limit;
    if (h->special == 12 && a[2]) {   /* Storm_EngineEvent: nur Session-/LAN-Ereignisse mit Namen, unabhaengig vom Loglimit (max. 400). Das Ereignis ist gueltig, die Engine greift gleich selbst darauf zu */
        static _Atomic unsigned shown;
        const uint64_t *vt = *(const uint64_t *const *)(uintptr_t)a[2];
        const char *const *ci = ((const char *const *(*)(uint64_t))(uintptr_t)vt[2])(a[2]);
        const char *nm = ci ? *ci : NULL;
        if (nm && (strstr(nm, "::session::") || strstr(nm, "::lan::") || strstr(nm, "::player::")) && atomic_fetch_add(&shown, 1) < 600) {
            fc4_logf("# Engine-Ereignis %s (0x%llx)", nm, (unsigned long long)a[2]);
            if (strstr(nm, "inEvent::Create") || strstr(nm, "RequestAddPlayer") || strstr(nm, "AcceptAddPlayerRequest")) {   /* Descriptor-Unterobjekte */
                static _Atomic unsigned dumped;
                if (atomic_fetch_add(&dumped, 1) < 24) {
                    uint64_t ev = a[2], f08 = 0, f28 = 0, f30 = 0, f38 = 0;
                    plat_try_read((const void *)(uintptr_t)(ev + 0x08), &f08, 8);
                    plat_try_read((const void *)(uintptr_t)(ev + 0x28), &f28, 8);
                    plat_try_read((const void *)(uintptr_t)(ev + 0x30), &f30, 8);
                    plat_try_read((const void *)(uintptr_t)(ev + 0x38), &f38, 8);
                    dump_obj("ev+0x08 ->", f08, 64);
                    dump_obj("ev+0x28 inline", ev + 0x28, 64);
                    dump_obj("*(ev+0x28) ->", f28, 64);
                    dump_obj("*(ev+0x30) ->", f30, 64);
                    dump_obj("*(ev+0x38) ->", f38, 64);
                    dump_obj("*(ev+0x268) ->", ev + 0x268, 16);
                    uint64_t o8 = 0; plat_try_read((const void *)(uintptr_t)f08, &o8, 8);
                    if (f08) { uint64_t m = 0; plat_try_read((const void *)(uintptr_t)(f08 + 0x20), &m, 8); dump_obj("*(*(ev+8)+0x20) Manager ->", m, 64); }
                }
            }
            if (strstr(nm, "::player::") || strstr(nm, "RequestJoin") || strstr(nm, "Ticket") || strstr(nm, "JoinRequest")) {   /* Layout fuer Beitritts-Ereignisse: erste 0x58 Byte + Felder +0x268/+0x270 */
                uint64_t q[11] = {0}, p268 = 0; uint32_t u270 = 0;
                plat_try_read((const void *)(uintptr_t)a[2], q, sizeof q);
                plat_try_read((const void *)(uintptr_t)(a[2] + 0x268), &p268, 8);
                plat_try_read((const void *)(uintptr_t)(a[2] + 0x270), &u270, 4);
                fc4_logf("#   Layout %s: %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx | +268=%llx +270=%x", nm,
                         (unsigned long long)q[0], (unsigned long long)q[1], (unsigned long long)q[2], (unsigned long long)q[3], (unsigned long long)q[4],
                         (unsigned long long)q[5], (unsigned long long)q[6], (unsigned long long)q[7], (unsigned long long)q[8], (unsigned long long)q[9],
                         (unsigned long long)q[10], (unsigned long long)p268, (unsigned)u270);
            }
        }
    }
    if (h->special == 9 && a[1]) {   /* Storm_EngineStart: Netzmodus und LAN-Flag der Engine-Konfiguration (unabhaengig vom Loglimit) */
        uint8_t *ec = (uint8_t *)(uintptr_t)a[1];
        int32_t mode; uint8_t lan[8];
        if (plat_try_read(ec + 0x78, &mode, 4) && plat_try_read(ec + 0x198, lan, sizeof lan)) {
            uint16_t port; memcpy(&port, lan + 4, 2);
            int set = h->override_val && mode == 0 && !lan[1];   /* bei Modus != 0 verwirft die Engine LAN-Ereignisse ohnehin */
            if (set) ec[0x199] = 1;
            fc4_logf("# Storm-Konfig: Modus=%d LAN-Flag=%u%s LAN-Port=%u +0x198=%u +0x19a=%u +0x19e=%u", (int)mode, lan[1], set ? " -> 1 (Override)" : "", port, lan[0], lan[2], lan[6]);
        }
    }
    if (logit) {
        char line[200];
        int n = snprintf(line, sizeof line, "%*s> %s(", s->depth * 2, "", d->name);
        size_t na = strlen(d->args);
        for (size_t i = 0; i < na && i < 6 && n < (int)sizeof line - 40; i++) {
            if (i) n += snprintf(line + n, sizeof line - (size_t)n, ", ");
            n += fmt_val(line + n, sizeof line - (size_t)n, d->args[i], a[i]);
        }
        if (na > 6 && n < (int)sizeof line - 8) n += snprintf(line + n, sizeof line - (size_t)n, ", +%zu", na - 6);
        uint64_t ra = *ret_slot;
        if (h->special == 8 && (int32_t)a[1] != 0) {
            uint64_t ovt = 0;
            if (a[0] && plat_try_read((const void *)(uintptr_t)a[0], &ovt, 8) && np_sess_soft_op(ovt)) {
                fc4_logf("# np_sess: Session-Op vt=0x%llx endete mit Status %d -> als Erfolg abgeschlossen (Rueckfall)", (unsigned long long)(ovt - (uint64_t)(uintptr_t)g_base), (int)a[1]);
                r->rsi = 0;
            }
        }
        if (h->special == 8 && (int32_t)a[1] != 0) {   /* NpOp_Complete mit Fehlerstatus: Zustand der Operation und des Unterobjekts [op+0xa8] mitloggen (nur lesen) */
            uint64_t vt = 0, sub = 0, subvt = 0;
            int32_t st10 = -1, st14 = -1, sub18 = -1, sub10 = -1;
            const uint8_t *op = (const uint8_t *)(uintptr_t)a[0];
            if (op && plat_try_read(op, &vt, 8)) {
                plat_try_read(op + 0x10, &st10, 4);
                plat_try_read(op + 0x14, &st14, 4);
                if (plat_try_read(op + 0xa8, &sub, 8) && sub && plat_try_read((const void *)(uintptr_t)sub, &subvt, 8)) {
                    plat_try_read((const void *)(uintptr_t)(sub + 0x10), &sub10, 4);
                    plat_try_read((const void *)(uintptr_t)(sub + 0x18), &sub18, 4);
                }
            }
            fc4_logf("# NpOp_Complete-Fehlerstatus %d: op.vt=0x%llx op+0x10=%d op+0x14=%d sub=0x%llx sub.vt=0x%llx sub+0x10=%d sub+0x18=%d",
                     (int)(int32_t)a[1], (unsigned long long)vt, (int)st10, (int)st14, (unsigned long long)sub, (unsigned long long)subvt, (int)sub10, (int)sub18);
        }
        if (h->special == 11 && a[2]) {   /* Storm-Ereignis: Klassenname ueber den Typ-Getter (vtable+0x10), den das Spiel direkt danach selbst aufruft; Klasseninfo+0 = Name */
            uint64_t vt = 0, get = 0, nm = 0;
            if (plat_try_read((const void *)(uintptr_t)a[2], &vt, 8) && vt && plat_try_read((const void *)(uintptr_t)(vt + 0x10), &get, 8)
                && g_base && get >= (uint64_t)(uintptr_t)g_base && get < (uint64_t)(uintptr_t)g_base + 0x2950000u) {
                const void *ci = ((const void *(*)(uint64_t))(uintptr_t)get)(a[2]);
                char nb[100];
                if (ci && plat_try_read(ci, &nm, 8)) { fmt_str(nb, sizeof nb, nm); fc4_logf("# %s: Ereignis %s", d->name, nb); }
            }
        }
        if (h->special == 10) {   /* sceNetBind(s, addr, len) / sceNetSendto(s, buf, len, flags, addr, len): Adresse lesbar loggen */
            uint8_t sa[8];
            uint64_t ap = strcmp(d->name, "sceNetBind") == 0 ? a[1] : a[4];
            if (ap && plat_try_read((const void *)(uintptr_t)ap, sa, sizeof sa))
                fc4_logf("# %s Ziel=%u.%u.%u.%u:%u", d->name, sa[4], sa[5], sa[6], sa[7], (unsigned)(sa[2] << 8 | sa[3]));
        }
        if (g_base && ra >= (uint64_t)(uintptr_t)g_base && ra < (uint64_t)(uintptr_t)g_base + 0x3500000u)
            fc4_logf("%s) ^0x%llx", line, (unsigned long long)(ra - (uint64_t)(uintptr_t)g_base)); /* Aufrufer als RVA */
        else
            fc4_logf("%s) ^%p", line, (void *)(uintptr_t)ra);
        for (unsigned k = 0; k < h->dump_n && k < 3; k++) {   /* Hot-Reload-Objekt-Dumps: Argument, optional 1-2 Mal dereferenziert */
            uint64_t v = a[h->dump[k].arg & 7];
            char tag[40]; int tn = snprintf(tag, sizeof tag, "a%d", (int)h->dump[k].arg);
            for (unsigned q = 0; q < h->dump[k].nder && v; q++) {
                uint64_t nv = 0;
                tn += snprintf(tag + tn, sizeof tag - (size_t)tn, "+%x>", (unsigned)h->dump[k].der[q]);
                v = plat_try_read((const void *)(uintptr_t)(v + h->dump[k].der[q]), &nv, 8) ? nv : 0;
            }
            dump_obj_ex(tag, v, 64, 0);   /* Hot-Dumps rufen nie Spielcode auf */
        }
        if (h->limit && c == h->limit) fc4_logf("# %s: Limit %u erreicht, weitere Aufrufe werden nicht mehr geloggt", d->name, h->limit);
    }
    if ((logit || h->override_val || h->special >= 2) && d->ret != 'v' && s->depth < (int)SHADOW_DEPTH) {
        s->st[s->depth].ret = *ret_slot;
        s->st[s->depth].id = id;
        s->st[s->depth].logit = (uint32_t)logit;
        memcpy(s->st[s->depth].a, a, sizeof a);
        s->depth++;
        *ret_slot = (uint64_t)(uintptr_t)fc4_ret_thunk;
    }
    s->busy = 0;
    return h->tramp;
}

uint64_t fc4_hook_post(uint64_t rax, uint64_t *rax_slot) {
    shadow_t *s = get_shadow();
    if (!s || s->depth <= 0) return 0; /* kann nicht vorkommen; Absturz waere die Folge */
    s->depth--;
    shadow_ent e = s->st[s->depth];
    if (!s->busy) {
        s->busy = 1;
        hook_t *h = &g_hooks[e.id];
        const fc4_hook_def *d = h->def;
        char outs[128] = "";
        size_t no = strlen(d->args), on = 0;
        for (size_t i = 0; i < no && i < 6 && on < sizeof outs - 40; i++) {
            if (d->args[i] != 'o') continue;
            int32_t ov;
            if (plat_try_read((const void *)(uintptr_t)e.a[i], &ov, 4)) {
                on += (size_t)snprintf(outs + on, sizeof outs - on, " out[%zu]=%d", i, (int)ov);
                /* Override (nur LAN-Test): Zustand, den das Spiel sieht, ersetzen */
                if (h->override_val && (int)(int32_t)rax == 0 && ov != h->override_val) {
                    int32_t nv = h->override_val;
                    memcpy((void *)(uintptr_t)e.a[i], &nv, 4);
                    on += (size_t)snprintf(outs + on, sizeof outs - on, " -> %d (Override)", (int)nv);
                }
            } else on += (size_t)snprintf(outs + on, sizeof outs - on, " out[%zu]=?", i);
        }
        if (h->special == 4 && (uint32_t)rax != 0) {   /* sceNpCheckNpAvailability: Fehler -> Erfolg, Abschluss folgt ueber PollAsync */
            atomic_store(&g_fake_req[atomic_fetch_add(&g_fake_pos, 1) % 16], (unsigned long)(e.a[0] & 0xffffffffu) + 1);
            if (rax_slot) *rax_slot = 0;
            on += (size_t)snprintf(outs + on, sizeof outs - on, " -> 0 (Override, req=0x%x)", (unsigned)e.a[0]);
            rax = 0;
        } else if (h->special == 6) {   /* auch bei Erfolg: PS5 hat echtes PSN, der echte Code wuerde nie bei Ubisoft gueltig sein; Dummy-Code gilt nur mit Ubi-Umleitung */   /* sceNpAuthGetAuthorizationCode(reqId, param, code*, issuer*): Fehler -> lokaler Dummy-Code (nur LAN) */
            uint8_t code[0x88];
            memset(code, 0, sizeof code);
            memcpy(code, "FC4LANDUMMYAUTHCODE", 19);
            int32_t issuer = 0;
            uint32_t probe;
            if (e.a[2] && plat_try_read((const void *)(uintptr_t)e.a[2], &probe, 4)) {
                memcpy((void *)(uintptr_t)e.a[2], code, sizeof code);
                if (e.a[3] && plat_try_read((const void *)(uintptr_t)e.a[3], &probe, 4)) memcpy((void *)(uintptr_t)e.a[3], &issuer, 4);
                atomic_store(&g_fake_req[atomic_fetch_add(&g_fake_pos, 1) % 16], (unsigned long)(e.a[0] & 0xffffffffu) + 1);
                if (rax_slot) *rax_slot = 0;
                on += (size_t)snprintf(outs + on, sizeof outs - on, " -> 0 (Dummy-Auth-Code, orig=0x%x, req=0x%x)", (unsigned)rax, (unsigned)e.a[0]);
                rax = 0;
            }
        } else if (h->special == 16 && (int32_t)rax != 0 && npid_same(e.a[0], e.a[1])) {   /* NpId-Vergleich (0x2942a40, nur LAN): lokale Pseudo-NpId gilt sceNp als ungueltig (0x80550605) -> Name selbst vergleichen */
            on += (size_t)snprintf(outs + on, sizeof outs - on, " -> 0 (Override, orig=0x%x)", (unsigned)rax);
            if (rax_slot) *rax_slot = 0;
            rax = 0;
        } else if (h->special == 15 && (int32_t)rax < 0) {   /* NpWebApi-Presence-/Freunde-Filter (nur LAN): Fehler -> Erfolg, Filter-ID 1 */
            on += (size_t)snprintf(outs + on, sizeof outs - on, " -> 1 (Override, orig=0x%x)", (unsigned)rax);
            if (rax_slot) *rax_slot = 1;
            rax = 1;
        } else if (h->special == 5) {                    /* sceNpPollAsync / sceNpAuthPollAsync (reqId, &result) */
            for (int k = 0; k < 16; k++) {
                if (atomic_load(&g_fake_req[k]) == (unsigned long)(e.a[0] & 0xffffffffu) + 1) {
                    int32_t zero = 0;
                    uint32_t probe;
                    if (e.a[1] && plat_try_read((const void *)(uintptr_t)e.a[1], &probe, 4)) memcpy((void *)(uintptr_t)e.a[1], &zero, 4);
                    atomic_store(&g_fake_req[k], 0);
                    if (rax_slot) *rax_slot = 0;
                    on += (size_t)snprintf(outs + on, sizeof outs - on, " -> 0, result=0 (Override, req=0x%x)", (unsigned)e.a[0]);
                    rax = 0;
                    break;
                }
            }
        }
        /* Lokale Identitaet (nur LAN): wenn PSN "abgemeldet" meldet, eine lokale Online-ID liefern */
        if ((h->special == 2 || h->special == 3) && h->online_id[0] && (uint32_t)rax == 0x80550006u) {
            char buf[36];
            memset(buf, 0, sizeof buf);
            strncpy(buf, h->online_id, 16);      /* OnlineId: data[16], term, 3 Byte Reserve; NpId: danach 16 Byte Null */
            size_t len = h->special == 2 ? 20 : 36;
            uint32_t probe;
            if (plat_try_read((const void *)(uintptr_t)e.a[1], &probe, 4)) {
                memcpy((void *)(uintptr_t)e.a[1], buf, len);
                if (rax_slot) *rax_slot = 0;
                rax = 0;
                on += (size_t)snprintf(outs + on, sizeof outs - on, " -> 0 (lokale ID \"%s\")", h->online_id);
            }
        }
        if (e.logit) {
            char v[120];
            fmt_val(v, sizeof v, d->ret, rax);
            fc4_logf("%*s< %s = %s%s", s->depth * 2, "", d->name, v, outs);
        }
        s->busy = 0;
    }
    return e.ret;
}

static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static int group_selected(const fc4_engine_cfg *c, const char *g) {
    if (!c || !c->groups[0]) return 1;
    if (!g) return 0;
    char key[80];
    snprintf(key, sizeof key, ",%s,", g);
    return strstr(c->groups, key) != NULL;
}

static uint8_t *g_blk;
static fc4_engine_cfg g_cfg;
static int g_have_cfg;
#define DYN_MAX 128

/* Per-Hook-Zustand (Spezialmodi, Ersatzfunktionen) aus Name und Konfig vorbelegen. */
static void setup_hook(size_t i, const fc4_hook_def *d, const fc4_engine_cfg *cfg, uint8_t *base) {
    hook_t *h = &g_hooks[i];
    h->dump_n = 0;
        h->def = d;
        h->limit = d->limit ? d->limit : (cfg ? cfg->limit : 0);
        h->override_val = (cfg && cfg->np_state > 0 && strcmp(d->name, "sceNpGetState") == 0) ? cfg->np_state : 0;
        h->special = strcmp(d->name, "NpOp_Complete") == 0 ? 8 : 0;   /* 8 = nur zusaetzliches Logging bei Fehlerstatus, aendert nichts */
        h->replace = NULL;
        if (strcmp(d->name, "Storm_EngineStart") == 0) { h->special = 9; h->override_val = cfg ? cfg->lan_flag : 0; }
        else if (strcmp(d->name, "Storm_EngineEvent") == 0) h->special = 12;
        else if (cfg && cfg->ubi_stub[0] && (strcmp(d->name, "sceHttpCreateConnectionWithURL") == 0 || strcmp(d->name, "sceHttpCreateRequestWithURL") == 0)) { h->special = 13; strncpy(g_ubi_stub, cfg->ubi_stub, sizeof g_ubi_stub - 1); }
        else if (strcmp(d->name, "Ubi_PostLogin_Cb") == 0 || strcmp(d->name, "Ubi_ProcessPostLogin") == 0) h->special = 14;
        else if (strcmp(d->name, "Storm_SessionEvent") == 0 || strcmp(d->name, "Storm_LanInEvent") == 0) h->special = 11;
        else if (strcmp(d->name, "sceNetBind") == 0 || strcmp(d->name, "sceNetSendto") == 0) h->special = 10;
        if (cfg && cfg->webapi_emu) {
            if (!g_wa_self[0]) snprintf(g_wa_self, sizeof g_wa_self, "%.16s", cfg->online_id);
            if (strcmp(d->name, "sceNpWebApiCreateRequest") == 0) h->replace = (void *)wa_create_request;
            else if (strcmp(d->name, "sceNpWebApiSendRequest") == 0) h->replace = (void *)wa_send_request;
            else if (strcmp(d->name, "sceNpWebApiGetHttpStatusCode") == 0) h->replace = (void *)wa_status;
            else if (strcmp(d->name, "sceNpWebApiReadData") == 0) h->replace = (void *)wa_read;
            else if (strcmp(d->name, "sceNpWebApiDeleteRequest") == 0 || strcmp(d->name, "sceNpWebApiAbortRequest") == 0) h->replace = (void *)wa_delete;
            else if (strcmp(d->name, "sceNpWebApiGetHttpResponseHeaderValueLength") == 0) h->replace = (void *)wa_hdr_len;
            else if (strcmp(d->name, "sceNpWebApiGetHttpResponseHeaderValue") == 0) h->replace = (void *)wa_hdr_val;
            else if (strcmp(d->name, "sceNpWebApiUtilityParseNpId") == 0) h->replace = (void *)wa_parse_npid;
        }
        if (cfg && cfg->np_ops) {
            if (strcmp(d->name, "NpOp_CheckAvail_Start") == 0) h->replace = (void *)np_op_avail_start_replacement;
            else if (strcmp(d->name, "NpOp_Plus_Start") == 0) h->replace = (void *)np_op_plus_start_replacement;
            else if (strcmp(d->name, "NpOp_Parental_Start") == 0) h->replace = (void *)np_op_parental_start_replacement;
            else if (strcmp(d->name, "NpOp_PlatSession_Start") == 0 || strncmp(d->name, "NpOp_PsnWebApi_", 15) == 0) {
                /* Presence laeuft mit WebApi-Emulation immer echt (der Verbraucher 0x615250 dereferenziert das Ergebnis); die Session-Ops nur mit np_sess=1.
                 * 0x613420 (Golden Ticket) bleibt ersetzt. */
                int pres = strstr(d->name, "615c20") != NULL, gold = strstr(d->name, "613420") != NULL;
                if (!(cfg->webapi_emu && !gold && (pres || cfg->np_sess))) h->replace = (void *)np_op_platsession_start_replacement;
            }
        }
        if (cfg && cfg->rv_login) {
            if (strcmp(d->name, "RV_IsLoggedIn") == 0) h->replace = (void *)rv_true_replacement;
            else if (strcmp(d->name, "GS_CreateSession") == 0 || strcmp(d->name, "GS_SearchSessions") == 0 || strcmp(d->name, "GS_RegisterURLs") == 0) h->replace = (void *)rv_false_replacement;
        }
        h->online_id[0] = 0;
        if (cfg && strcmp(d->name, "sceNpWebApiCreateServicePushEventFilter") == 0) h->special = 15;
        if (cfg && strcmp(d->name, "NpUtil_CmpNpId") == 0) h->special = 16;
        if (cfg && cfg->np_avail) {
            if (strcmp(d->name, "sceNpCheckNpAvailability") == 0) h->special = 4;
            else if (strcmp(d->name, "sceNpPollAsync") == 0) h->special = 5;
        }
        if (cfg && cfg->np_auth) {
            if (strcmp(d->name, "sceNpAuthGetAuthorizationCode") == 0) h->special = 6;
            else if (strcmp(d->name, "sceNpAuthPollAsync") == 0) h->special = 5;
        }
        if (cfg && cfg->online_id[0] && !h->special) {
            if (strcmp(d->name, "sceNpGetOnlineId") == 0) h->special = 2;
            else if (strcmp(d->name, "sceNpGetNpId") == 0) h->special = 3;
            if (h->special) strncpy(h->online_id, cfg->online_id, 16);
        }
    h->target = base + d->rva;
}

/* Sprung/Stub/Trampolin fuer Hook i anlegen und das Ziel patchen. NULL = ok, sonst Grund. atomic: 8-Byte-Schreibzugriff (Hot-Reload bei laufenden Threads). */
static const char *patch_hook(size_t i, int atomic) {
    hook_t *h = &g_hooks[i];
    const fc4_hook_def *d = h->def;
    static char why[80];
    uint8_t *stub = g_blk + i * SLOT_SIZE;
    uint8_t *tr = stub + STUB_SIZE;
    /* Stub: mov r11d, id ; jmp [rip+0] ; .quad fc4_hook_common */
    uint8_t sb[STUB_SIZE] = { 0x41, 0xBB, 0, 0, 0, 0, 0xFF, 0x25, 0, 0, 0, 0 };
    uint32_t id = (uint32_t)i;
    memcpy(sb + 2, &id, 4);
    put64(sb + 12, (uint64_t)(uintptr_t)fc4_hook_common);
    /* Trampolin */
    uint8_t tb[SLOT_SIZE - STUB_SIZE];
    memset(tb, 0xCC, sizeof tb);
    memcpy(tb, d->orig, d->stolen);
    int bad = 0;
    for (unsigned j = 0; j < d->nfix; j++) {
        int32_t disp;
        memcpy(&disp, tb + d->fix_off[j], 4);
        int64_t absd = (int64_t)(intptr_t)(h->target + d->fix_end[j]) + disp;
        int64_t nd = absd - (int64_t)(intptr_t)(tr + d->fix_end[j]);
        if (nd != (int32_t)nd) { bad = 1; break; }
        int32_t nd32 = (int32_t)nd;
        memcpy(tb + d->fix_off[j], &nd32, 4);
    }
    if (bad) { snprintf(why, sizeof why, "Fixup ausserhalb +-2GB"); return why; }
    tb[d->stolen] = 0xFF; tb[d->stolen + 1] = 0x25;
    memset(tb + d->stolen + 2, 0, 4);
    put64(tb + d->stolen + 6, (uint64_t)(uintptr_t)(h->target + d->stolen));
    /* Sprung am Ziel */
    int64_t rel = (int64_t)(intptr_t)stub - (int64_t)(intptr_t)(h->target + 5);
    if (rel != (int32_t)rel) { snprintf(why, sizeof why, "Stub ausserhalb +-2GB"); return why; }
    uint8_t patch[FC4_MAX_STEAL];
    memset(patch, 0x90, sizeof patch);
    patch[0] = 0xE9;
    int32_t rel32 = (int32_t)rel;
    memcpy(patch + 1, &rel32, 4);
    if (!h->tramp) { memcpy(stub, sb, sizeof sb); memcpy(tr, tb, sizeof tb); }   /* Slot einmal aufbauen; Wieder-Einschalten nutzt ihn weiter */
    h->tramp = tr;
    if (atomic) {   /* Hot-Reload bei laufenden Threads: Reste zuerst, dann das erste Wort mit einem 8-Byte-Schreibzugriff */
        uint8_t w8[8];
        if (!plat_try_read(h->target, w8, 8)) { snprintf(why, sizeof why, "Ziel nicht lesbar"); return why; }
        if (d->stolen > 8 && plat_write_code(h->target + 8, patch + 8, (size_t)d->stolen - 8) != 0) { snprintf(why, sizeof why, "Schreiben fehlgeschlagen"); return why; }
        memcpy(w8, patch, d->stolen < 8 ? d->stolen : 8);
        if (plat_patch8(h->target, w8) != 0) { snprintf(why, sizeof why, "Schreiben fehlgeschlagen"); return why; }
    } else if (plat_write_code(h->target, patch, d->stolen) != 0) { snprintf(why, sizeof why, "Schreiben fehlgeschlagen"); return why; }
    h->installed = 1;
    return NULL;
}

/* Hook zur Laufzeit ausschalten: Originalbytes zurueck (Slot/Trampolin bleiben, laufende Aufrufe enden normal). */
static const char *unpatch_hook(size_t i) {
    hook_t *h = &g_hooks[i];
    const fc4_hook_def *d = h->def;
    static char why[80];
    uint8_t w8[8];
    if (!h->installed) return NULL;
    if (!plat_try_read(h->target, w8, 8)) { snprintf(why, sizeof why, "Ziel nicht lesbar"); return why; }
    if (d->stolen > 8 && plat_write_code(h->target + 8, d->orig + 8, (size_t)d->stolen - 8) != 0) { snprintf(why, sizeof why, "Schreiben fehlgeschlagen"); return why; }
    memcpy(w8, d->orig, d->stolen < 8 ? d->stolen : 8);
    if (plat_patch8(h->target, w8) != 0) { snprintf(why, sizeof why, "Schreiben fehlgeschlagen"); return why; }
    h->installed = 0;
    return NULL;
}

/* link::Connect (0x26f86d0) waehlt bei vorhandenem Punch-Dienst das Ereignis Punch; der Server dazu existiert nicht mehr, es ginge nie ein Paket raus.
 * je 0x26f88d5 -> jmp 0x26f88d5: immer Reach (SYN direkt an die Adresse der Gegenstelle). */
#define P2P_DIRECT_RVA 0x26f88adu
int fc4_patch_p2p_direct(uint8_t *base) {
    static const uint8_t want[6] = { 0x80, 0x7d, 0x10, 0x00, 0x74, 0x22 };
    uint8_t cur[6], jmp = 0xeb;
    if (!plat_try_read(base + P2P_DIRECT_RVA, cur, sizeof cur)) { fc4_logf("# p2p_direct: Adresse nicht lesbar"); return -1; }
    if (memcmp(cur, want, 4) == 0 && cur[4] == 0xeb && cur[5] == 0x22) return 0;
    if (memcmp(cur, want, sizeof want) != 0) { fc4_logf("# p2p_direct: Originalbytes passen nicht, nicht gepatcht"); return -1; }
    if (plat_write_code(base + P2P_DIRECT_RVA + 4, &jmp, 1) != 0 || !plat_try_read(base + P2P_DIRECT_RVA, cur, sizeof cur) || cur[4] != 0xeb) { fc4_logf("# p2p_direct: Schreiben fehlgeschlagen"); return -1; }
    fc4_logf("# p2p_direct: Verbindungsaufbau auf direkt umgestellt (0x26f88b1)");
    return 0;
}

size_t fc4_engine_install(const fc4_hook_def *defs, size_t n, uint8_t *base, const fc4_engine_cfg *cfg) {
    if (n > FC4_MAX_HOOKS - DYN_MAX) n = FC4_MAX_HOOKS - DYN_MAX;
    g_n = n;
    g_base = base; g_np_sess = cfg ? cfg->np_sess : 0;
    g_static_n = n;
    if (cfg) { g_cfg = *cfg; g_have_cfg = 1; }
    int patch = cfg ? cfg->patch : 1;
    uint8_t *blk = NULL;
    if (patch) {
        plat_trace("E1 vor alloc_exec_near");
        blk = plat_alloc_exec_near(base, (n + DYN_MAX) * SLOT_SIZE);
        g_blk = blk;
        fc4_logf("# engine: Exec-Block %p (Basis %p)", (void *)blk, (void *)base);
        if (cfg && cfg->trace) fc4_log_flush();
        if (!blk) { fc4_logf("# engine: kein Exec-Speicher in der Naehe von %p", (void *)base); return 0; }
    }
    if (patch && cfg && cfg->p2p_direct) fc4_patch_p2p_direct(base);
    size_t ok = 0, skipped = 0, filtered = 0, mismatch = 0;
    plat_trace("E2 Schleife startet n=%d", (int)n);
    for (size_t i = 0; i < n; i++) {
        const fc4_hook_def *d = &defs[i];
        hook_t *h = &g_hooks[i];
        h->def = d;
        h->limit = d->limit ? d->limit : (cfg ? cfg->limit : 0);
        setup_hook(i, d, cfg, base);
        if (i % 40 == 0) plat_trace("E3 Hook %d: %s", (int)i, d->name);
        if (!group_selected(cfg, d->group)) { filtered++; continue; }
        if (cfg && cfg->first && ok >= cfg->first) { filtered++; continue; }
        const char *why = NULL;
        uint8_t cur[FC4_MAX_STEAL];
        if (!d->enabled || d->stolen < 5 || d->stolen > FC4_MAX_STEAL) why = "vom Generator abgelehnt";
        else if (!plat_try_read(h->target, cur, d->stolen)) why = "Adresse nicht lesbar";
        else if (memcmp(cur, d->orig, d->stolen) != 0) why = "Originalbytes passen nicht (falsche Version/Basis?)";
        if (why) { fc4_logf("# engine: %s uebersprungen: %s", d->name, why); skipped++; if (why[0] == 'O') mismatch++; continue; }
        if (!patch) { ok++; continue; }
        if (cfg && cfg->trace) { fc4_logf("# patch %zu %s rva=0x%x stolen=%u", i, d->name, d->rva, d->stolen); fc4_log_flush(); }
        why = patch_hook(i, 0);
        if (why) { fc4_logf("# engine: %s uebersprungen: %s", d->name, why); skipped++; continue; }
        ok++;
    }
    fc4_logf("# engine: %s: %zu Hooks %s, %zu uebersprungen (davon %zu mit falschen Originalbytes), %zu nicht ausgewaehlt (von %zu)",
             patch ? "Patchlauf" : "Trockenlauf", ok, patch ? "installiert" : "passen", skipped, mismatch, filtered, n);
    return ok;
}

void fc4_engine_dump(void) {
    for (size_t i = 0; i < g_n; i++)
        if (g_hooks[i].installed)
            fc4_logf("# count %s %u", g_hooks[i].def->name, atomic_load(&g_hooks[i].calls));
}
unsigned fc4_engine_calls(size_t i) { return i < g_n ? atomic_load(&g_hooks[i].calls) : 0; }
unsigned long fc4_engine_total_calls(void) {
    unsigned long t = 0;
    for (size_t i = 0; i < g_n; i++) t += atomic_load(&g_hooks[i].calls);
    return t;
}
size_t fc4_engine_installed_count(void) {
    size_t c = 0;
    for (size_t i = 0; i < g_n; i++) c += g_hooks[i].installed;
    return c;
}
int fc4_engine_is_installed(size_t i) { return i < g_n && g_hooks[i].installed; }


/* ---- Hot-Reload: Hooks zur Laufzeit hinzufuegen/aendern/abschalten (Defs kommen vom PC-Werkzeug tools/hotload.py) ---- */
static fc4_hook_def g_dyn_def[DYN_MAX];
static char g_dyn_name[DYN_MAX][48], g_dyn_args[DYN_MAX][16], g_dyn_grp[DYN_MAX][24];
static uint8_t g_dyn_used[DYN_MAX];

static void parse_dump_spec(hook_t *h, const char *spec) {
    h->dump_n = 0;
    if (!spec) return;
    while (*spec && h->dump_n < 3) {
        char *e;
        long arg = strtol(spec, &e, 10);
        if (e == spec || arg < 0 || arg > 5) break;
        int k = h->dump_n;
        h->dump[k].arg = (int8_t)arg; h->dump[k].nder = 0;
        spec = e;
        while (*spec == '+' && h->dump[k].nder < 3) {
            unsigned long off = strtoul(spec + 1, &e, 16);
            if (e == spec + 1 || off > 0xffff) break;
            h->dump[k].der[h->dump[k].nder++] = (uint16_t)off;
            spec = e;
        }
        h->dump_n++;
        while (*spec && *spec != ',') spec++;
        if (*spec == ',') spec++;
    }
}

static int dyn_find(const char *name) {
    for (int k = 0; k < DYN_MAX; k++) if (g_dyn_used[k] && !strcmp(g_dyn_name[k], name)) return k;
    return -1;
}

/* Rueckgabe: 1 = neu installiert, 2 = geaendert/wieder eingeschaltet, 0 = unveraendert, <0 = Fehler (msg erklaert). */
int fc4_engine_hot_set(const fc4_hook_def *def, const char *dump_spec, char *msg, size_t cap) {
    msg[0] = 0;
    if (!g_blk || !g_have_cfg || !g_cfg.patch) { snprintf(msg, cap, "Patchmodus aus"); return -1; }
    if (!def->enabled || def->stolen < 5 || def->stolen > FC4_MAX_STEAL) { snprintf(msg, cap, "vom Generator abgelehnt"); return -2; }
    for (size_t i = 0; i < g_static_n; i++)
        if (g_hooks[i].def && g_hooks[i].def->rva == def->rva && g_hooks[i].installed) { snprintf(msg, cap, "RVA 0x%x ist schon als %s gehookt", def->rva, g_hooks[i].def->name); return -3; }
    for (size_t i = 0; i < g_static_n; i++)
        if (g_hooks[i].def && !strcmp(g_hooks[i].def->name, def->name)) { snprintf(msg, cap, "Name belegt (statisch)"); return -3; }
    int k = dyn_find(def->name), isnew = 0;
    if (k < 0) {
        for (k = 0; k < DYN_MAX && g_dyn_used[k]; k++) {}
        if (k >= DYN_MAX) { snprintf(msg, cap, "keine freien Hot-Slots (max. %d)", DYN_MAX); return -4; }
        isnew = 1;
    } else if (g_dyn_def[k].rva != def->rva) { snprintf(msg, cap, "RVA geaendert (0x%x -> 0x%x): neuen Namen waehlen", g_dyn_def[k].rva, def->rva); return -5; }
    size_t id = g_static_n + (size_t)k;
    hook_t *h = &g_hooks[id];
    if (isnew || !h->installed) {
        uint8_t cur[FC4_MAX_STEAL];
        if (!plat_try_read(g_base + def->rva, cur, def->stolen)) { snprintf(msg, cap, "Adresse nicht lesbar"); return -6; }
        if (memcmp(cur, def->orig, def->stolen) != 0) { snprintf(msg, cap, "Originalbytes passen nicht"); return -7; }
    }
    fc4_hook_def *d = &g_dyn_def[k];
    int changed = isnew;
    char nargs[16], ngrp[24];
    snprintf(nargs, sizeof nargs, "%s", def->args ? def->args : "");
    snprintf(ngrp, sizeof ngrp, "%s", def->group ? def->group : "");
    if (!isnew && (strcmp(nargs, g_dyn_args[k]) || d->ret != def->ret || d->limit != def->limit)) changed = 1;
    snprintf(g_dyn_name[k], sizeof g_dyn_name[k], "%s", def->name);
    snprintf(g_dyn_args[k], sizeof g_dyn_args[k], "%s", nargs);
    snprintf(g_dyn_grp[k], sizeof g_dyn_grp[k], "%s", ngrp);
    fc4_hook_def keep_orig = *d;
    *d = *def;
    if (!isnew) {   /* Originalbytes/Laenge/Fixups gehoeren zum gepatchten Slot und bleiben bei Aenderungen erhalten */
        d->stolen = keep_orig.stolen; d->nfix = keep_orig.nfix;
        memcpy(d->fix_off, keep_orig.fix_off, sizeof d->fix_off); memcpy(d->fix_end, keep_orig.fix_end, sizeof d->fix_end);
        memcpy(d->orig, keep_orig.orig, sizeof d->orig);
    }
    d->name = g_dyn_name[k]; d->args = g_dyn_args[k]; d->group = g_dyn_grp[k];
    g_dyn_used[k] = 1;
    h->def = d; h->dyn = 1;
    h->limit = d->limit ? d->limit : g_cfg.limit;
    setup_hook(id, d, &g_cfg, g_base);
    parse_dump_spec(h, dump_spec);
    if (id + 1 > g_n) g_n = id + 1;
    if (!h->installed) {
        const char *why = patch_hook(id, 1);
        if (why) { snprintf(msg, cap, "%s", why); g_dyn_used[k] = isnew ? 0 : g_dyn_used[k]; return -8; }
        return isnew ? 1 : 2;
    }
    return changed ? 2 : 0;
}

/* Alle Hot-Hooks, deren Name nicht in names[0..n) steht, abschalten (Originalbytes zurueck). Rueckgabe: Anzahl abgeschaltet. */
int fc4_engine_hot_prune(const char *const *names, size_t n) {
    int cnt = 0;
    for (int k = 0; k < DYN_MAX; k++) {
        if (!g_dyn_used[k]) continue;
        int keep = 0;
        for (size_t j = 0; j < n; j++) if (!strcmp(names[j], g_dyn_name[k])) { keep = 1; break; }
        if (keep) continue;
        hook_t *h = &g_hooks[g_static_n + (size_t)k];
        if (h->installed) {
            const char *why = unpatch_hook(g_static_n + (size_t)k);
            if (why) { fc4_logf("# hot: %s abschalten fehlgeschlagen: %s", g_dyn_name[k], why); continue; }
            fc4_logf("# hot: %s abgeschaltet", g_dyn_name[k]);
            cnt++;
        }
    }
    return cnt;
}
