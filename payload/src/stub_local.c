#include "stub_local.h"
#include "log.h"
#include "lan_disc.h"
#include "platform.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ===================================================================== Hilfen */
static char g_ip[20];         /* eigene IP als Text */
static char g_name[24];
static uint32_t g_ipn;        /* eigene IP, Netzwerk-Bytefolge */
/* Identitaet je Konsole aus der IP ableiten: beide Konsolen brauchen verschiedene PIDs, und jede muss die PID der anderen kennen.
 * PID = GUID aus der profileId; Drahtformat u32,u16,u16,4xu16 little-endian (Parser 0x258d250). */
static uint32_t ip_host(uint32_t net) { return (net & 255) << 24 | ((net >> 8) & 255) << 16 | ((net >> 16) & 255) << 8 | net >> 24; }
static void profile_id(char *o, size_t cap, uint32_t net) { snprintf(o, cap, "00000000-1111-2222-3333-4444%08x", ip_host(net)); }
/* RV-Verbindungs-ID (Register_V1). Das Spiel macht daraus die Nutzer-ID (0x5e38a6), peerGUID und den Spielerschluessel der Session; bei gleicher ID auf
 * beiden Konsolen lehnt der Host den Beitritt ab ("Already connected and still not timeout", 0x6099f0). */
static uint32_t conn_id(uint32_t net) { return 0x01000000u | (ip_host(net) & 0xffffffu); }
static void profile_pid(uint8_t *o, uint32_t net) {
    uint32_t h = ip_host(net);
    const uint16_t w[8] = { 0, 0, 0x1111, 0x2222, 0x3333, 0x4444, (uint16_t)(h >> 16), (uint16_t)h };
    for (int i = 0; i < 8; i++) { o[2 * i] = (uint8_t)w[i]; o[2 * i + 1] = (uint8_t)(w[i] >> 8); }
}
static size_t ap(char *o, size_t cap, size_t n, const char *fmt, ...) {
    if (n >= cap) return n;
    va_list v; va_start(v, fmt);
    int r = vsnprintf(o + n, cap - n, fmt, v);
    va_end(v);
    if (r < 0) return n;
    return n + (size_t)r >= cap ? cap - 1 : n + (size_t)r;
}
static void iso(char *o, size_t cap, long long t) {
    long long days = t / 86400, rem = t % 86400;
    if (rem < 0) { rem += 86400; days--; }
    long long z = days + 719468, era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097), yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    long long y = (long long)yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    unsigned d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    snprintf(o, cap, "%04lld-%02u-%02uT%02d:%02d:%02d.000000Z", y, m, d, (int)(rem / 3600), (int)(rem % 3600 / 60), (int)(rem % 60));
}

/* ===================================================================== Ubisoft-HTTP */
static const char *const UBI_NAMES[] = { "profiles/sessions", "users", "policies", "config", "profiles", "entities", "events", "friends", "sessions",
    "profiles/rewards", "profiles/actions", "spaces/entities", "all_spaces/entities", "all_profiles/entities", "profiles/entities", "news",
    "friends/profiles", "spaces", "applications" };
static const char *const UBI_SWITCHES[] = { "ContentFiltering", "FriendsProposal", "FriendsRequest", "FriendsLookup", "SocialfeedRead", "SocialfeedWrite",
    "Localization", "UplayWin", "UplayFriends", "Entities", "Profiles", "Users", "Connection", "Messaging", "News", "Event", "UplayPassport",
    "ExtendSession", "KeepAlive", "UseNonBlockingHttpRequestsPS4", "Everything" };
static const char *const UBI_GATEWAY[] = { "spaces/entities", "profiles/entities", "all_spaces/entities", "all_profiles/entities", "news",
    "profiles/rewards", "profiles/actions", "sessions", "profiles" };   /* "profiles" v2: Lookup Freund -> profileId (0x283a1a0) */
#define N_ARR(a) (sizeof(a) / sizeof((a)[0]))

static size_t ubi_config(char *o, size_t cap) {
    char base[48], prudp[80];
    snprintf(base, sizeof base, "http://%s:%d", g_ip, FC4_UBI_PORT);
    snprintf(prudp, sizeof prudp, "prudp:/address=%s;port=%d", g_ip, FC4_RV_PORT);
    static const char *const rvn[2] = { "FC4C_PS4_DEFAULT", "FC4C_PS4" };
    size_t n = 0;
    n = ap(o, cap, n, "{\"configuration\": {\"platformConfig\": {}, \"resources\": [");
    for (size_t i = 0; i < N_ARR(UBI_NAMES); i++)
        for (int v = 1; v <= 3; v++)
            n = ap(o, cap, n, "%s{\"name\": \"%s\", \"url\": \"%s/v%d/%s\", \"version\": %d}", (i || v > 1) ? ", " : "", UBI_NAMES[i], base, v, UBI_NAMES[i], v);
    for (int i = 0; i < 2; i++) n = ap(o, cap, n, ", {\"name\": \"%s\", \"url\": \"%s\", \"version\": 1}", rvn[i], prudp);
    n = ap(o, cap, n, "], \"legacyUrls\": [");
    for (int i = 0; i < 2; i++) n = ap(o, cap, n, "%s{\"name\": \"%s\", \"url\": \"%s\"}", i ? ", " : "", rvn[i], prudp);
    n = ap(o, cap, n, "], \"sandboxes\": [");
    for (int i = 0; i < 2; i++) n = ap(o, cap, n, "%s{\"name\": \"%s\", \"friendlyName\": \"%s\", \"url\": \"%s\"}", i ? ", " : "", rvn[i], rvn[i], prudp);
    n = ap(o, cap, n, "], \"uplayServices\": [");
    for (int i = 0; i < 2; i++) n = ap(o, cap, n, "%s{\"name\": \"%s\", \"friendlyName\": \"%s\", \"url\": \"%s\"}", i ? ", " : "", rvn[i], rvn[i], prudp);
    n = ap(o, cap, n, "], \"gatewayResources\": [");
    for (size_t i = 0; i < N_ARR(UBI_GATEWAY); i++)
        for (int v = 1; v <= 3; v++)
            n = ap(o, cap, n, "%s{\"name\": \"%s\", \"url\": \"%s/v%d/%s\", \"version\": %d}", (i || v > 1) ? ", " : "", UBI_GATEWAY[i], base, v, UBI_GATEWAY[i], v);
    n = ap(o, cap, n, "], \"punch\": {}, \"events\": {\"sendPeriodMilliseconds\": 600000, \"queues\": []}, "
        "\"sdkConfig\": {\"ticketTTL\": 3600, \"keepAliveTimeoutMin\": 60, \"lspPort\": 0, \"timeoutSec\": 30}, \"featuresSwitches\": [");
    for (size_t i = 0; i < N_ARR(UBI_SWITCHES); i++) n = ap(o, cap, n, "%s{\"name\": \"%s\", \"value\": true}", i ? ", " : "", UBI_SWITCHES[i]);
    n = ap(o, cap, n, "]}}");
    return n;
}

static size_t profile_entry(char *o, size_t cap, size_t n, int first, uint32_t net, const char *name) {
    char id[40]; profile_id(id, sizeof id, net);
    return ap(o, cap, n, "%s{\"profileId\": \"%s\", \"userId\": \"00000000-1111-2222-3333-5555%08x\", \"platformType\": \"psn\", "
        "\"idOnPlatform\": \"10000%010u\", \"nameOnPlatform\": \"%s\"}", first ? "" : ", ", id, ip_host(net), ip_host(net), name);
}
static int name_ok(const char *s) { for (; *s; s++) if (!((*s >= '0' && *s <= '9') || ((*s | 32) >= 'a' && (*s | 32) <= 'z') || *s == '_' || *s == '-')) return 0; return 1; }
/* key als ganzes Listenelement in der Abfrage? (Trenner: alles ausser Namenszeichen; %2C = Komma) */
static int query_has(const char *q, const char *key) {
    size_t l = strlen(key);
    if (!l) return 0;
    for (const char *p = strstr(q, key); p; p = strstr(p + 1, key)) {
        char b[2] = { p > q ? p[-1] : 0, 0 }, e[2] = { p[l], 0 };
        int lb = !b[0] || !name_ok(b) || (p - q >= 3 && p[-3] == '%');
        if (lb && (!e[0] || !name_ok(e))) return 1;
    }
    return 0;
}
/* GET /v2/profiles?nameOnPlatform=..&platformType=psn | ?profileId=.. | ?idOnPlatform=..; Wurzel mit genau einem Array (Leser 0x283e7c0) */
static size_t ubi_profiles(const char *q, char *o, size_t cap) {
    fc4_lan_peer pe[FC4_LAN_MAX_PEERS];
    size_t np = fc4_lan_table_get(pe, FC4_LAN_MAX_PEERS, plat_time_ms()), n = 0, c = 0;
    n = ap(o, cap, n, "{\"profiles\": [");
    for (size_t i = 0; i <= np; i++) {
        uint32_t net = i < np ? pe[i].ip : g_ipn; const char *nm = i < np ? pe[i].name : g_name;
        char id[40], us[40], pl[20]; profile_id(id, sizeof id, net); snprintf(pl, sizeof pl, "10000%010u", ip_host(net));
        snprintf(us, sizeof us, "00000000-1111-2222-3333-5555%08x", ip_host(net));   /* userId wie in der Login-Antwort */
        if (!name_ok(nm) || !(query_has(q, nm) || query_has(q, id) || query_has(q, us) || query_has(q, pl))) continue;
        n = profile_entry(o, cap, n, c++ == 0, net, nm);
    }
    n = ap(o, cap, n, "]}");
    fc4_logf("# Stub-Profile: %.200s -> %u Treffer", q, (unsigned)c);
    return n;
}

size_t fc4_stub_ubi_answer(const char *method, const char *path, const char *body, char *o, size_t cap) {
    size_t plen = strcspn(path, "?");
    while (plen > 1 && path[plen - 1] == '/') plen--;
    if (!strcmp(method, "POST") && plen == 21 && !strncmp(path, "/v2/profiles/sessions", 21)) {
        char name[24] = "LanPlayer1";
        const char *k = body ? strstr(body, "\"nameOnPlatform\"") : NULL;
        if (k) {
            k = strchr(k + 16, '"');
            if (k) { k++; size_t i = 0; while (*k && *k != '"' && i < sizeof name - 1) name[i++] = *k++; name[i] = 0; if (!i) strcpy(name, "LanPlayer1"); }
            if (name_ok(name)) { snprintf(g_name, sizeof g_name, "%s", name); fc4_lan_set_name(name); }   /* Beacon-Name = Name, den das Spiel fuehrt */
        } else if (g_name[0]) snprintf(name, sizeof name, "%s", g_name);
        char pid[40]; profile_id(pid, sizeof pid, g_ipn);
        long long now = (long long)time(NULL);
        char t1[40], t2[40];
        iso(t1, sizeof t1, now + 86400LL * 365); iso(t2, sizeof t2, now);
        return (size_t)snprintf(o, cap,
            "{\"platformType\": \"psn\", \"ticket\": \"FC4LAN-LOCAL-TICKET\", \"token\": \"FC4LAN-LOCAL-TOKEN\", "
            "\"profileId\": \"%s\", \"userId\": \"00000000-1111-2222-3333-5555%08x\", "
            "\"spaceId\": \"00000000-1111-2222-3333-444444444403\", \"sessionId\": \"00000000-1111-2222-3333-444444444404\", "
            "\"productId\": \"00000000-1111-2222-3333-444444444405\", \"nameOnPlatform\": \"%s\", \"idOnPlatform\": \"10000%010u\", "
            "\"username\": \"%s\", \"environment\": \"Prod\", \"hasAcceptedLegalOptins\": true, \"initializeUser\": false, "
            "\"expiration\": \"%s\", \"serverTime\": \"%s\", \"clientIp\": \"%s\", \"accountIssues\": null}", pid, ip_host(g_ipn), name, ip_host(g_ipn), name, t1, t2, g_ip);
    }
    if (!strcmp(method, "GET") && strstr(path, "/configuration")) return ubi_config(o, cap);
    if (!strcmp(method, "GET") && plen > 9 && !strncmp(path + plen - 9, "/profiles", 9) && path[plen]) return ubi_profiles(path + plen + 1, o, cap);
    if (strstr(path, "entities")) return (size_t)snprintf(o, cap, "{\"entities\": []}");
    return (size_t)snprintf(o, cap, "{}");
}

#define HTTP_SLOTS 6
typedef struct { int fd; uint64_t last; size_t nin, nout, sent; char in[4096]; char out[14336]; int done; } http_slot;
static http_slot g_http[HTTP_SLOTS];
static int g_lfd = -1, g_ufd = -1;
static unsigned g_req_log;

static void http_close(http_slot *s) { if (s->fd >= 0) plat_tcp_close(s->fd); s->fd = -1; s->nin = s->nout = s->sent = 0; s->done = 0; }
static int ci_prefix(const char *p, const char *k) { for (; *k; p++, k++) if ((*p | 32) != (*k | 32)) return 0; return 1; }
static void http_handle(http_slot *s) {
    s->in[s->nin] = 0;
    char *hend = strstr(s->in, "\r\n\r\n");
    if (!hend) return;
    size_t hlen = (size_t)(hend - s->in) + 4, clen = 0;
    for (char *l = strstr(s->in, "\r\n"); l && l < hend; l = strstr(l + 2, "\r\n"))
        if (ci_prefix(l + 2, "content-length:")) clen = (size_t)atoi(l + 17);
    if (s->nin < hlen + clen) return;                /* Body noch nicht komplett */
    char method[12], path[512];
    if (sscanf(s->in, "%11s %511s", method, path) != 2) { s->done = 1; return; }
    char *body = s->in + hlen;
    if (hlen + clen < sizeof s->in) body[clen] = 0;
    char *json = s->out + 200;
    size_t jn = fc4_stub_ubi_answer(method, path, body, json, sizeof s->out - 200);
    int hn = snprintf(s->out, 200, "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n", jn);
    memmove(s->out + hn, json, jn);
    s->nout = (size_t)hn + jn; s->sent = 0; s->done = 1;
    if (g_req_log < 40) { g_req_log++; fc4_logf("# Stub-Ubi: %s %.100s -> %zu Bytes", method, path, jn); }
}
static void http_poll(void) {
    uint64_t now = plat_time_ms();
    for (int i = 0; i < 4; i++) {                    /* neue Verbindungen */
        int fd = plat_tcp_accept(g_lfd);
        if (fd < 0) break;
        int k = -1;
        for (int j = 0; j < HTTP_SLOTS; j++) if (g_http[j].fd < 0) { k = j; break; }
        if (k < 0) { uint64_t old = ~0ull; for (int j = 0; j < HTTP_SLOTS; j++) if (g_http[j].last < old) { old = g_http[j].last; k = j; } http_close(&g_http[k]); }
        g_http[k].fd = fd; g_http[k].last = now; g_http[k].nin = g_http[k].nout = g_http[k].sent = 0; g_http[k].done = 0;
    }
    for (int j = 0; j < HTTP_SLOTS; j++) {
        http_slot *s = &g_http[j];
        if (s->fd < 0) continue;
        if (!s->done) {
            int r = plat_tcp_recv(s->fd, s->in + s->nin, sizeof s->in - 1 - s->nin);
            if (r == 0) { http_close(s); continue; }
            if (r > 0) { s->nin += (size_t)r; s->last = now; http_handle(s); }
        }
        if (s->done && s->sent < s->nout) {
            int r = plat_tcp_send(s->fd, s->out + s->sent, s->nout - s->sent);
            if (r > 0) { s->sent += (size_t)r; s->last = now; }
        }
        if ((s->done && s->sent >= s->nout) || now - s->last > 15000) http_close(s);
    }
}

/* ===================================================================== RC4 / Inflate */
void fc4_rc4(const uint8_t *key, size_t kl, const uint8_t *in, uint8_t *out, size_t n) {
    uint8_t S[256]; unsigned i, j = 0;
    for (i = 0; i < 256; i++) S[i] = (uint8_t)i;
    for (i = 0; i < 256; i++) { j = (j + S[i] + key[i % kl]) & 255; uint8_t t = S[i]; S[i] = S[j]; S[j] = t; }
    i = j = 0;
    for (size_t k = 0; k < n; k++) {
        i = (i + 1) & 255; j = (j + S[i]) & 255;
        uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
        out[k] = in[k] ^ S[(uint8_t)(S[i] + S[j])];
    }
}

typedef struct { const uint8_t *in; size_t n, pos; uint32_t buf; int cnt; uint8_t *out; size_t cap, o; int err; } infl;
typedef struct { uint16_t count[16], sym[288]; } huff;
static int getbits(infl *s, int need) {
    uint32_t v = s->buf;
    while (s->cnt < need) {
        if (s->pos >= s->n) { s->err = 1; return 0; }
        v |= (uint32_t)s->in[s->pos++] << s->cnt; s->cnt += 8;
    }
    s->buf = v >> need; s->cnt -= need;
    return (int)(v & ((1u << need) - 1));
}
static int hbuild(huff *h, const uint16_t *len, int n) {
    memset(h->count, 0, sizeof h->count);
    for (int i = 0; i < n; i++) h->count[len[i]]++;
    if (h->count[0] == n) return 0;
    int left = 1;
    for (int l = 1; l < 16; l++) { left <<= 1; left -= h->count[l]; if (left < 0) return left; }
    uint16_t offs[16]; offs[1] = 0;
    for (int l = 1; l < 15; l++) offs[l + 1] = (uint16_t)(offs[l] + h->count[l]);
    for (int i = 0; i < n; i++) if (len[i]) h->sym[offs[len[i]]++] = (uint16_t)i;
    return left;
}
static int hdecode(infl *s, const huff *h) {
    int code = 0, first = 0, index = 0;
    for (int l = 1; l < 16; l++) {
        code |= getbits(s, 1);
        if (s->err) return -1;
        int c = h->count[l];
        if (code - c < first) return h->sym[index + (code - first)];
        index += c; first += c; first <<= 1; code <<= 1;
    }
    return -1;
}
static const uint16_t LBASE[29] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
static const uint16_t LEXT[29] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
static const uint16_t DBASE[30] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
static const uint16_t DEXT[30] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
static int codes(infl *s, const huff *lc, const huff *dc) {
    for (;;) {
        int sym = hdecode(s, lc);
        if (sym < 0) return -1;
        if (sym < 256) { if (s->o >= s->cap) return -2; s->out[s->o++] = (uint8_t)sym; }
        else if (sym == 256) return 0;
        else {
            sym -= 257;
            if (sym >= 29) return -3;
            int len = LBASE[sym] + getbits(s, LEXT[sym]);
            int ds = hdecode(s, dc);
            if (ds < 0 || ds >= 30) return -4;
            size_t dist = (size_t)DBASE[ds] + (size_t)getbits(s, DEXT[ds]);
            if (s->err || dist > s->o || s->o + (size_t)len > s->cap) return -5;
            for (int i = 0; i < len; i++) { s->out[s->o] = s->out[s->o - dist]; s->o++; }
        }
    }
}
int fc4_inflate(const uint8_t *in, size_t n, uint8_t *out, size_t cap) {
    infl s = { in, n, 0, 0, 0, out, cap, 0, 0 };
    int last;
    do {
        last = getbits(&s, 1);
        int type = getbits(&s, 2);
        if (s.err) return -10;
        if (type == 0) {
            s.buf = 0; s.cnt = 0;
            if (s.pos + 4 > s.n) return -11;
            unsigned len = in[s.pos] | (in[s.pos + 1] << 8);
            if ((len ^ 0xffffu) != (unsigned)(in[s.pos + 2] | (in[s.pos + 3] << 8))) return -12;
            s.pos += 4;
            if (s.pos + len > s.n || s.o + len > s.cap) return -13;
            memcpy(out + s.o, in + s.pos, len); s.o += len; s.pos += len;
        } else if (type == 1) {
            static huff lc, dc; static int init;
            if (!init) {
                uint16_t l[288]; int i;
                for (i = 0; i < 144; i++) l[i] = 8;
                for (; i < 256; i++) l[i] = 9;
                for (; i < 280; i++) l[i] = 7;
                for (; i < 288; i++) l[i] = 8;
                hbuild(&lc, l, 288);
                for (i = 0; i < 30; i++) l[i] = 5;
                hbuild(&dc, l, 30);
                init = 1;
            }
            int r = codes(&s, &lc, &dc);
            if (r) return r - 20;
        } else if (type == 2) {
            static const uint8_t ORDER[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
            uint16_t lengths[320]; huff lc, dc;
            int nlen = getbits(&s, 5) + 257, ndist = getbits(&s, 5) + 1, ncode = getbits(&s, 4) + 4;
            if (s.err || nlen > 286 || ndist > 30) return -14;
            int i;
            for (i = 0; i < ncode; i++) lengths[ORDER[i]] = (uint16_t)getbits(&s, 3);
            for (; i < 19; i++) lengths[ORDER[i]] = 0;
            if (hbuild(&lc, lengths, 19) != 0) return -15;
            i = 0;
            while (i < nlen + ndist) {
                int sym = hdecode(&s, &lc);
                if (sym < 0) return -16;
                if (sym < 16) lengths[i++] = (uint16_t)sym;
                else {
                    int len = 0, rep;
                    if (sym == 16) { if (i == 0) return -17; len = lengths[i - 1]; rep = 3 + getbits(&s, 2); }
                    else if (sym == 17) rep = 3 + getbits(&s, 3);
                    else rep = 11 + getbits(&s, 7);
                    if (i + rep > nlen + ndist) return -18;
                    while (rep--) lengths[i++] = (uint16_t)len;
                }
            }
            int e = hbuild(&lc, lengths, nlen);
            if (e < 0 || (e > 0 && nlen - lc.count[0] != 1)) return -19;
            e = hbuild(&dc, lengths + nlen, ndist);
            if (e < 0 || (e > 0 && ndist - dc.count[0] != 1)) return -19;
            int r = codes(&s, &lc, &dc);
            if (r) return r - 30;
        } else return -9;
    } while (!last);
    return (int)s.o;
}

/* ===================================================================== RV: PRUDP v0 + RMC */
static uint32_t g_base[16]; static uint8_t g_have[16];
static struct { uint8_t clientsig[4]; int has; unsigned sseq; uint16_t seen[256]; unsigned nseen; } g_rv;
static const uint8_t SERVER_SIG[4] = { 0xa1, 0xb2, 0xc3, 0xd4 };
static const uint8_t RC4KEY[5] = { 'C', 'D', '&', 'M', 'L' };
static uint8_t g_ctx_dummy;

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t wsum(const uint8_t *d, size_t n) {
    uint32_t s = 0; size_t i = 0;
    for (; i + 4 <= n; i += 4) s += rd32(d + i);
    if (i < n) { uint8_t t[4] = { 0, 0, 0, 0 }; memcpy(t, d + i, n - i); s += rd32(t); }
    return s;
}
void fc4_stub_rv_reset(void) { memset(g_base, 0, sizeof g_base); memset(g_have, 0, sizeof g_have); memset(&g_rv, 0, sizeof g_rv); }

static size_t build_pkt(uint8_t *o, uint8_t src, uint8_t dst, int typ, int fl, uint8_t sess, const uint8_t sig[4], uint16_t seq,
                        const uint8_t *connsig, int frag, const uint8_t *pl, size_t pn) {
    size_t n = 0;
    o[n++] = src; o[n++] = dst; o[n++] = (uint8_t)((fl << 3) | typ); o[n++] = sess;
    memcpy(o + n, sig, 4); n += 4;
    o[n++] = (uint8_t)seq; o[n++] = (uint8_t)(seq >> 8);
    if (typ == 0 || typ == 1) { memcpy(o + n, connsig, 4); n += 4; }
    if (typ == 2) o[n++] = (uint8_t)frag;
    if (pn) { memcpy(o + n, pl, pn); n += pn; }
    wr32(o + n, g_base[src >> 4] + wsum(o, n));
    return n + 4;
}

/* RMC-Hilfen */
static size_t wstr(uint8_t *o, const char *t) { size_t l = strlen(t) + 1; o[0] = (uint8_t)l; o[1] = (uint8_t)(l >> 8); memcpy(o + 2, t, l); return l + 2; }
static size_t rmc_frame(uint8_t *o, uint32_t callid, const char *method, const uint8_t *pl, size_t pn, int is_login) {
    char proto[96], mn[128];
    const char *c = strstr(method, "::"), *last = NULL;
    for (; c; c = strstr(c + 2, "::")) last = c;
    size_t pl_ = last ? (size_t)(last - method) : strlen(method);
    if (pl_ >= sizeof proto) pl_ = sizeof proto - 1;
    memcpy(proto, method, pl_); proto[pl_] = 0;
    snprintf(mn, sizeof mn, "%s*", method);
    size_t n = 4;
    n += wstr(o + n, proto);
    o[n++] = 0; o[n++] = 1;
    wr32(o + n, callid); n += 4;
    n += wstr(o + n, mn);
    (void)is_login;
    if (pn) { memcpy(o + n, pl, pn); n += pn; }
    wr32(o, (uint32_t)(n - 4));
    return n;
}
/* Antwort-Nutzdaten verschluesseln: RC4(KEY, [cnt] + zlib(stored)) */
static size_t rmc_wrap(uint8_t *o, const uint8_t *raw, size_t n) {
    uint8_t tmp[1440]; size_t t = 0;
    tmp[t++] = 1;                      /* cnt (Kompressionsverhaeltnis, aufgerundet; gespeichert = 1) */
    tmp[t++] = 0x78; tmp[t++] = 0x01;  /* zlib-Kopf */
    size_t pos = 0;
    do {
        size_t k = n - pos > 65535 ? 65535 : n - pos;
        int fin = pos + k >= n;
        tmp[t++] = (uint8_t)fin; tmp[t++] = (uint8_t)k; tmp[t++] = (uint8_t)(k >> 8); tmp[t++] = (uint8_t)~k; tmp[t++] = (uint8_t)(~k >> 8);
        memcpy(tmp + t, raw + pos, k); t += k; pos += k;
    } while (pos < n);
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < n; i++) { a = (a + raw[i]) % 65521; b = (b + a) % 65521; }
    tmp[t++] = (uint8_t)(b >> 8); tmp[t++] = (uint8_t)b; tmp[t++] = (uint8_t)(a >> 8); tmp[t++] = (uint8_t)a;
    fc4_rc4(RC4KEY, sizeof RC4KEY, tmp, o, t);
    return t;
}

static int ends(const char *m, const char *suffix) { size_t a = strlen(m), b = strlen(suffix); return a >= b && !strcmp(m + a - b, suffix); }

/* ---- eigene GameSession (nur Stub-Thread) + Antworten aus den Sessions der anderen Konsolen */
static fc4_lan_sess g_sess;
static uint32_t g_sess_seq;
static char g_url[160];
typedef struct { const uint8_t *p; size_t n, o; int err; } rdr;
static uint32_t r32(rdr *r) { if (r->err || r->n - r->o < 4) { r->err = 1; return 0; } uint32_t v = rd32(r->p + r->o); r->o += 4; return v; }
static void rskip(rdr *r, size_t k) { if (r->err || r->n - r->o < k) r->err = 1; else r->o += k; }
static uint32_t r16(rdr *r) { if (r->err || r->n - r->o < 2) { r->err = 1; return 0; } uint32_t v = (uint32_t)(r->p[r->o] | r->p[r->o + 1] << 8); r->o += 2; return v; }
static void r_types(rdr *r) { uint32_t n = r32(r); while (n-- && !r->err) { rskip(r, r16(r)); rskip(r, 2); } }   /* Typtabelle: n x (string, u16 Version) */
static void sess_props(rdr *r) {
    uint32_t n = r32(r);
    while (n-- && !r->err) {
        uint32_t id = r32(r), v = r32(r);
        if (r->err) break;
        int i = 0; while (i < g_sess.nprop && g_sess.prop[i].id != id) i++;
        if (i == g_sess.nprop) { if (i >= FC4_LAN_MAX_PROPS) continue; g_sess.nprop++; }
        g_sess.prop[i].id = id; g_sess.prop[i].val = v;
    }
}
static void sess_parts(rdr *r, int add) {
    uint32_t n = r32(r);
    while (n-- && !r->err) {
        const uint8_t *pid = r->p + r->o; rskip(r, 16);
        if (r->err) break;
        int i = 0; while (i < g_sess.npart && memcmp(g_sess.part[i], pid, 16)) i++;
        if (add && i == g_sess.npart && i < FC4_LAN_MAX_PARTS) memcpy(g_sess.part[g_sess.npart++], pid, 16);
        else if (!add && i < g_sess.npart) { g_sess.npart--; memmove(g_sess.part[i], g_sess.part[i + 1], 16u * (size_t)(g_sess.npart - i)); }
    }
}
static int sess_key_own(rdr *r) { uint32_t t = r32(r), i = r32(r); return !r->err && g_sess.active && t == g_sess.type && i == g_sess.id; }
/* der URL-Parser des Spiels (0x25a47b0/0x25a6180) bricht beim ersten leeren Wert ab. Ohne Punch-Server steht "punchGUID=;type=2" in der URL,
 * type geht verloren und die Adresse landet im privaten statt im oeffentlichen Feld (Versand an 0.0.0.0:0). Leere Felder daher weglassen. */
static void url_clean(char *d, size_t cap, const char *u) {
    size_t n = 0;
    while (*u) {
        size_t l = strcspn(u, ";");
        if (l && u[l - 1] != '=' && n + l + 2 <= cap) { if (n) d[n++] = ';'; memcpy(d + n, u, l); n += l; }
        u += l; if (*u) u++;
    }
    d[n] = 0;
}
/* Eigenschaften im Klartext. 0x69 = Koop offen (Engine 0x1000001A, gesetzt in 0x97d9a0), 0x78 = Sessionart, 0x8c = Zugangsart (0x10000007). */
static void props_str(char *o, size_t cap, const fc4_lan_sess *s) {
    size_t n = 0; o[0] = 0;
    for (int i = 0; i < s->nprop && n + 20 < cap; i++) n += (size_t)snprintf(o + n, cap - n, "%s%x=%x", i ? " " : "", s->prop[i].id, s->prop[i].val);
}
static void props_log(const char *what, const fc4_lan_sess *s) {
    static char last[2][160]; static unsigned c; char t[160]; props_str(t, sizeof t, s);
    char *l = last[s->ip && s->ip != g_ipn];
    if (c >= 200 || !strcmp(l, t)) return;                /* nur bei Aenderung */
    c++; snprintf(l, sizeof last[0], "%s", t); fc4_logf("# Stub-RV Props %s %u:%u: %s", what, s->type, s->id, t);
}
static size_t w_result(uint8_t *o, size_t cap, const fc4_lan_sess *s, int parts) {   /* GameSessionSearchResult [+ Teilnehmerliste] */
    char url[sizeof s->url + 1]; url_clean(url, sizeof url, s->url);
    size_t ul = strlen(url) + 1, need = 8 + 16 + 4 + 2 + ul + 4 + 8u * s->nprop + (parts ? 4 + 16u * s->npart : 0), n = 0;
    if (need > cap) return 0;
    wr32(o, s->type); wr32(o + 4, s->id); memcpy(o + 8, s->pid, 16); n = 24;
    wr32(o + n, 1); n += 4; n += wstr(o + n, url);
    wr32(o + n, s->nprop); n += 4;
    for (int i = 0; i < s->nprop; i++) { wr32(o + n, s->prop[i].id); wr32(o + n + 4, s->prop[i].val); n += 8; }
    if (parts) { wr32(o + n, s->npart); n += 4; memcpy(o + n, s->part, 16u * s->npart); n += 16u * s->npart; }
    return n;
}
static void log_hex(const char *what, const uint8_t *p, size_t n) {
    static unsigned c; if (c >= 60) return;
    c++;
    for (size_t o = 0; o < n && o < 480; o += 80) {   /* Logzeilen fassen nur 232 Zeichen */
        char t[161]; size_t k = 0;
        for (; k < 80 && o + k < n; k++) snprintf(t + 2 * k, 3, "%02x", p[o + k]);
        fc4_logf("# Stub-RV %s (%u Bytes) +%u: %s", what, (unsigned)n, (unsigned)o, t);
    }
}
/* Koop-Session, deren Host Koop (noch) nicht geoeffnet hat: 0x69 = 0. Der Host wuerde mit "Not accepting new peers" ablehnen, die Suche liefe in einer Schleife. 0x78 = 3 ist PvP. */
static int sess_closed(const fc4_lan_sess *s) {
    int open = -1, kind = -1;
    for (int i = 0; i < s->nprop; i++) { if (s->prop[i].id == 0x69) open = s->prop[i].val != 0; if (s->prop[i].id == 0x78) kind = (int)s->prop[i].val; }
    return open == 0 && kind != 3;
}
static size_t sess_handle(const char *m, const uint8_t *rest, size_t rn, uint8_t *pl, size_t cap, int *known) {
    rdr r = { rest, rn, 0, 0 };
    r_types(&r);
    *known = 1;
    if (ends(m, "::CreateSession_V1")) {
        memset(&g_sess, 0, sizeof g_sess);
        g_sess.type = r32(&r); if (r.err || !g_sess.type) g_sess.type = 1;
        g_sess.id = (ip_host(g_ipn) & 0xff) << 16 | (++g_sess_seq & 0xffff);   /* je Konsole eindeutig, nie 0 */
        profile_pid(g_sess.pid, g_ipn);
        snprintf(g_sess.url, sizeof g_sess.url, "%s", g_url);
        sess_props(&r);
        g_sess.active = 1;
        props_log("eigen", &g_sess);
        fc4_lan_sess_publish(&g_sess);
        fc4_logf("# Stub-RV: Session %u:%u angelegt, props=%d, url=%s", g_sess.type, g_sess.id, g_sess.nprop, g_sess.url);
        wr32(pl, g_sess.type); wr32(pl + 4, g_sess.id);
        return 8;
    }
    if (ends(m, "::RegisterURLs_V1")) {
        uint32_t c = r32(&r), l = c ? r16(&r) : 0; const uint8_t *u = r.p + r.o; rskip(&r, l);
        if (!r.err && l > 1 && l < sizeof g_url) {
            memcpy(g_url, u, l); g_url[l - 1] = 0;
            if (g_sess.active) { memcpy(g_sess.url, g_url, sizeof g_url); fc4_lan_sess_publish(&g_sess); }
        }
        return 0;
    }
    if (ends(m, "::UpdateSession_V1")) { if (sess_key_own(&r)) { sess_props(&r); props_log("eigen", &g_sess); fc4_lan_sess_publish(&g_sess); } return 0; }
    if (ends(m, "::AddParticipants_V1") || ends(m, "::RemoveParticipants_V1")) {
        int add = ends(m, "::AddParticipants_V1");
        log_hex(add ? "AddParticipants" : "RemoveParticipants", rest, rn);
        if (sess_key_own(&r)) { sess_parts(&r, add); if (add) sess_parts(&r, add); fc4_lan_sess_publish(&g_sess); }
        return 0;
    }
    if (ends(m, "::AbandonSession_V1") || ends(m, "::DeleteSession_V1")) {
        if (sess_key_own(&r)) { g_sess.active = 0; fc4_lan_sess_publish(&g_sess); fc4_logf("# Stub-RV: Session %u aufgegeben", g_sess.id); }
        return 0;
    }
    if (ends(m, "::SplitSession_V1")) {                                               /* Antwort = neuer GameSessionKey (Leser ab 0x25e87a8) */
        log_hex("SplitSession", rest, rn);
        g_sess.id = (ip_host(g_ipn) & 0xff) << 16 | (++g_sess_seq & 0xffff); if (!g_sess.type) g_sess.type = 1;
        if (g_sess.active) fc4_lan_sess_publish(&g_sess);
        wr32(pl, g_sess.type); wr32(pl + 4, g_sess.id);
        return 8;
    }
    int with = ends(m, "::SearchSessionsWithParticipants_V1"), all = ends(m, "::SearchSessions_V1"), get = ends(m, "::GetSession_V1");
    if (with || all || get) {
        static fc4_lan_sess rs[FC4_LAN_MAX_PEERS];      /* nur Stub-Thread; nicht auf den Stack (9 KB) */
        size_t c = fc4_lan_sess_get(rs, FC4_LAN_MAX_PEERS, plat_time_ms()), n = get ? 0 : 4; uint32_t hit = 0, shut = 0;
        log_hex(with ? "SearchSessionsWithParticipants" : all ? "SearchSessions" : "GetSession", rest, rn);
        uint32_t type = r32(&r), a = r32(&r); size_t list = r.o;                      /* with: Anzahl PIDs; get: Session-ID */
        if (r.err) { type = 0; a = 0; }
        if (get && type == g_sess.type && a == g_sess.id && g_sess.active && c < FC4_LAN_MAX_PEERS) rs[c++] = g_sess;
        for (size_t i = 0; i < c && !(get && hit); i++) {
            if (type && rs[i].type != type) continue;
            if (get && rs[i].id != a) continue;
            if (all && sess_closed(&rs[i])) { shut++; continue; }
            if (with) {                                                               /* nur Sessions mit einem der angefragten Teilnehmer */
                int f = 0;
                for (uint32_t k = 0; k < a && !f && list + 16u * (size_t)(k + 1) <= rn; k++)
                    for (int j = 0; j < rs[i].npart; j++) if (!memcmp(rs[i].part[j], rest + list + 16u * k, 16)) f = 1;
                if (!f) continue;
            }
            size_t w = w_result(pl + n, cap - n, &rs[i], with);
            if (!w) break;
            n += w; hit++; props_log("LAN", &rs[i]);
        }
        if (!get) wr32(pl, hit);
        fc4_logf("# Stub-RV: %s -> %u von %u LAN-Sessions (%u geschlossen)", m, hit, (unsigned)c, shut);
        if (get && !hit) { *known = 0; return 0; }
        return n;
    }
    *known = 0;
    return 0;
}

/* Verarbeitet einen entschluesselten RMC-Request; schreibt Antwortrahmen nach resp, Rueckgabe = Laenge (0 = keine Antwort). */
static size_t rmc_handle(const uint8_t *raw, size_t n, uint8_t *resp, size_t cap) {
    (void)cap;
    if (n < 12) return 0;
    size_t o = 4;
    uint32_t sl = (uint32_t)(raw[o] | raw[o + 1] << 8); o += 2 + sl;
    if (o + 5 > n) return 0;
    o += 1;                                          /* Typ */
    uint32_t callid = rd32(raw + o); o += 4;
    if (o + 2 > n) return 0;
    uint32_t ml = (uint32_t)(raw[o] | raw[o + 1] << 8); o += 2;
    if (o + ml > n || ml == 0 || ml > 120) return 0;
    char method[128]; memcpy(method, raw + o, ml); method[ml] = 0; o += ml;
    const uint8_t *rest = raw + o; size_t rn = n - o;
    uint8_t pl[1100]; size_t pn = 0;
    static unsigned lg; if (lg < 60) { lg++; fc4_logf("# Stub-RV: %s call=%u", method, callid); }
    if (ends(method, "::LoginWithToken_V2")) {
        uint8_t guid[16]; profile_pid(guid, g_ipn);              /* PID = profileId */
        char url[96]; snprintf(url, sizeof url, "prudp:/address=%s;port=%d;stream=3;sid=1;type=2", g_ip, FC4_RV_PORT);
        memcpy(pl, guid, 16); pn = 16;
        pn += wstr(pl + pn, url); wr32(pl + pn, 0); pn += 4; pn += wstr(pl + pn, ""); wr32(pl + pn, (uint32_t)time(NULL)); pn += 4;
        return rmc_frame(resp, callid, method, pl, pn, 1);
    }
    if (ends(method, "::Register_V1")) {
        char url[200] = "";
        if (rn >= 10) { uint32_t ul = (uint32_t)(rest[8] | rest[9] << 8); if (ul && ul < sizeof url && 10 + ul <= rn) { memcpy(url, rest + 10, ul); url[ul - 1] = 0; } }
        wr32(pl, 0x10001); wr32(pl + 4, conn_id(g_ipn)); pn = 8; pn += wstr(pl + pn, url);
        return rmc_frame(resp, callid, method, pl, pn, 0);
    }
    int known = 0;
    if (strstr(method, "GameSessionProtocol::")) {
        pn = sess_handle(method, rest, rn, pl, sizeof pl, &known);
        if (known) return rmc_frame(resp, callid, method, pl, pn, 0);
        pn = 0;
    }
    if (ends(method, "::RequestTips_V1") || ends(method, "::SyncFriends_V1")) { wr32(pl, 0); pn = 4; }
    else if (ends(method, "::RequestVipInfo_V1") || ends(method, "::RefreshPVPVipInfo_V1")) { pl[0] = pl[1] = 0; pn = 2; }   /* beide Antwort-Leser 0x2056480 (rmc_reader) */
    else if (ends(method, "UserStorageProtocol::SearchContentsWithTotal_V1")) { wr32(pl, 0); wr32(pl + 4, 0); pn = 8; }   /* Leser 0x25fffc0: Liste (u32 Anzahl) + u32 Gesamtzahl */
    else if (ends(method, "NewsProtocol::GetNewsByChannelType_V1")) { wr32(pl, 0); wr32(pl + 4, 0); pn = 8; }
    else if (ends(method, "::SetLocaleCode_V1") || ends(method, "::UpdateFullGameStatus_V1") || ends(method, "GameSessionProtocol::UpdateSession_V1") ||
             ends(method, "GameSessionProtocol::AddParticipants_V1") || ends(method, "GameSessionProtocol::RegisterURLs_V1") ||
             ends(method, "GameSessionProtocol::DeleteSession_V1") || ends(method, "GameSessionProtocol::LeaveSession_V1") || ends(method, "GameSessionProtocol::RemoveParticipants_V1") || ends(method, "GameSessionProtocol::SendInvitation_V1") || ends(method, "GameSessionProtocol::AcceptInvitation_V1") || ends(method, "GameSessionProtocol::DeclineInvitation_V1") || ends(method, "GameSessionProtocol::CancelInvitation_V1") || ends(method, "GameSessionProtocol::SendTextMessage_V1") || ends(method, "GameSessionProtocol::JoinSession_V1") || ends(method, "GameSessionProtocol::AbandonSession_V1") || ends(method, "GameSessionProtocol::MigrateHost_V1")) pn = 0;
    else { log_hex(method, rest, rn); return 0; }     /* unbekannt: keine Antwort (wie rv_stub.py) */
    return rmc_frame(resp, callid, method, pl, pn, 0);
}

int fc4_stub_rv_packet(const uint8_t *p, size_t n, uint8_t out[][1500], size_t *outlen, int max) {
    (void)g_ctx_dummy;
    if (n < 14 || max < 1) return 0;
    uint8_t t = p[0] >> 4;
    if (!g_have[t]) { g_base[t] = rd32(p + n - 4) - wsum(p, n - 4); g_have[t] = 1; }
    if (rd32(p + n - 4) != g_base[t] + wsum(p, n - 4)) { /* Pruefsumme falsch: Python-Stub antwortet trotzdem */ }
    uint8_t src = p[0], dst = p[1], sess = p[3]; int typ = p[2] & 7, fl = p[2] >> 3;
    const uint8_t *sig = p + 4; (void)sig;
    uint16_t seq = (uint16_t)(p[8] | p[9] << 8);
    size_t o = 10; const uint8_t *connsig = NULL;
    if (typ == 0 || typ == 1) { if (o + 4 > n) return 0; connsig = p + o; o += 4; }
    if (typ == 2) { if (o >= n) return 0; o++; }
    if (fl & 8) { o += 2; }
    if (o + 4 > n) return 0;
    const uint8_t *pl = p + o; size_t pn = n - 4 - o;
    int cnt = 0;
    if (typ == 0) { memset(&g_rv, 0, sizeof g_rv); }
    if (typ == 0 && (fl & 4)) {
        outlen[cnt] = build_pkt(out[cnt], dst, src, 0, 1, sess, connsig, seq, SERVER_SIG, 0, NULL, 0); cnt++;
    } else if (typ == 1 && (fl & 4)) {
        outlen[cnt] = build_pkt(out[cnt], dst, src, 1, 1, sess, connsig, seq, SERVER_SIG, 0, NULL, 0); cnt++;
        memcpy(g_rv.clientsig, connsig, 4); g_rv.has = 1;
    } else if ((typ == 2 || typ == 3 || typ == 4) && (fl & 4)) {
        static const uint8_t zero4[4] = { 0, 0, 0, 0 };
        outlen[cnt] = build_pkt(out[cnt], dst, src, typ, 1, sess, g_rv.has ? g_rv.clientsig : zero4, seq, NULL, typ == 2 ? p[10] : 0, NULL, 0); cnt++;
        int seen = 0;
        for (unsigned i = 0; i < g_rv.nseen; i++) if (g_rv.seen[i] == seq) seen = 1;
        if (typ == 2 && pn && !seen) {
            if (g_rv.nseen < 256) g_rv.seen[g_rv.nseen++] = seq;
            uint8_t dec[2048]; size_t dn = 0;
            if (pn <= sizeof dec) {
                uint8_t tmp[2048];
                fc4_rc4(RC4KEY, sizeof RC4KEY, pl, tmp, pn);
                if (tmp[0] == 0) { memcpy(dec, tmp + 1, pn - 1); dn = pn - 1; }
                else if (pn > 3) { int r = fc4_inflate(tmp + 3, pn - 3, dec, sizeof dec); dn = r > 0 ? (size_t)r : 0; }   /* zlib-Kopf (2 Byte) + cnt-Byte uebersprungen */
            }
            if (dn) {
                uint8_t resp[1360]; size_t rn = rmc_handle(dec, dn, resp, sizeof resp);
                if (rn && cnt < max) {
                    uint8_t w[1440]; size_t wn = rmc_wrap(w, resp, rn);
                    g_rv.sseq++;
                    outlen[cnt] = build_pkt(out[cnt], dst, src, 2, 6, sess, g_rv.clientsig, (uint16_t)g_rv.sseq, NULL, 0, w, wn); cnt++;
                }
            }
        }
    }
    return cnt;
}

static void rv_poll(void) {
    for (int i = 0; i < 16; i++) {
        uint8_t buf[2048]; uint32_t ip = 0; uint16_t port = 0;
        int n = plat_udp_recv_from(g_ufd, buf, sizeof buf, &ip, &port);
        if (n <= 0) break;
        static uint8_t out[4][1500]; size_t ol[4];
        int c = fc4_stub_rv_packet(buf, (size_t)n, out, ol, 4);
        for (int k = 0; k < c; k++) plat_udp_sendto(g_ufd, ip, port, out[k], ol[k]);
    }
}

/* ===================================================================== Start / Poll */
int fc4_stub_start(uint32_t ip_net, const char *name) {
    snprintf(g_ip, sizeof g_ip, "%u.%u.%u.%u", ip_net & 255, (ip_net >> 8) & 255, (ip_net >> 16) & 255, ip_net >> 24);
    g_ipn = ip_net; fc4_lan_set_self(ip_net);
    snprintf(g_name, sizeof g_name, "%s", name && name[0] ? name : "LanPlayer1");
    for (int j = 0; j < HTTP_SLOTS; j++) g_http[j].fd = -1;
    fc4_stub_rv_reset();
    g_lfd = plat_tcp_listen(FC4_UBI_PORT);
    g_ufd = plat_udp_open(FC4_RV_PORT);
    fc4_logf("# Stub lokal: IP %s, Ubi-HTTP :%d (fd %d), RV-UDP :%d (fd %d)", g_ip, FC4_UBI_PORT, g_lfd, FC4_RV_PORT, g_ufd);
    return (g_lfd >= 0 && g_ufd >= 0) ? 0 : -1;
}
void fc4_stub_poll(void) {
    if (g_lfd >= 0) http_poll();
    if (g_ufd >= 0) rv_poll();
}
void fc4_stub_stop(void) {
    for (int j = 0; j < HTTP_SLOTS; j++) if (g_http[j].fd >= 0) http_close(&g_http[j]);
    if (g_lfd >= 0) plat_tcp_close(g_lfd);
    if (g_ufd >= 0) plat_udp_close(g_ufd);
    g_lfd = g_ufd = -1;
}
