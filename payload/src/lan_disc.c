#include "lan_disc.h"
#include "log.h"
#include "platform.h"
#include <stdatomic.h>
#include <string.h>

static fc4_lan_peer g_peers[FC4_LAN_MAX_PEERS];
static size_t g_npeers;

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)(v >> 16)); put16(p + 2, (uint16_t)v); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)get16(p) << 16) | get16(p + 2); }

size_t fc4_lan_encode(uint8_t *out, uint16_t game_port, uint32_t session, const char *name) {
    memcpy(out, "FC4L", 4);
    out[4] = 1; out[5] = 1;
    put16(out + 6, game_port);
    put32(out + 8, session);
    memset(out + 12, 0, 16);
    if (name) strncpy((char *)out + 12, name, 16);
    return FC4_LAN_PKT_LEN;
}

int fc4_lan_decode(const uint8_t *in, size_t n, fc4_lan_peer *p) {
    if (n != FC4_LAN_PKT_LEN || memcmp(in, "FC4L", 4) || in[4] != 1 || in[5] != 1) return 0;
    uint32_t s = get32(in + 8);
    if (!s) return 0;
    memset(p, 0, sizeof *p);
    p->game_port = get16(in + 6);
    p->session = s;
    memcpy(p->name, in + 12, 16);
    p->name[16] = 0;
    for (size_t i = 0; p->name[i]; i++) if ((uint8_t)p->name[i] < 0x20 || (uint8_t)p->name[i] > 0x7e) p->name[i] = '?';
    return 1;
}

int fc4_lan_table_update(const fc4_lan_peer *p) {
    for (size_t i = 0; i < g_npeers; i++)
        if (g_peers[i].ip == p->ip && g_peers[i].session == p->session) { g_peers[i] = *p; return 0; }
    for (size_t i = 0; i < g_npeers; i++)           /* abgelaufenen Platz wiederverwenden */
        if (p->last_ms - g_peers[i].last_ms > FC4_LAN_PEER_TTL_MS) { g_peers[i] = *p; return 1; }
    if (g_npeers >= FC4_LAN_MAX_PEERS) return -1;
    g_peers[g_npeers++] = *p;
    return 1;
}

size_t fc4_lan_table_get(fc4_lan_peer *out, size_t cap, uint64_t now_ms) {
    size_t k = 0;
    for (size_t i = 0; i < g_npeers && k < cap; i++)
        if (now_ms - g_peers[i].last_ms <= FC4_LAN_PEER_TTL_MS) out[k++] = g_peers[i];
    return k;
}
void fc4_lan_table_clear(void) { g_npeers = 0; }

/* ---- Session-Austausch. Stub-Thread und LAN-Takt laufen in verschiedenen Threads -> kurzer Spinlock. */
static fc4_lan_sess g_rs[FC4_LAN_MAX_PEERS], g_own;
static size_t g_nrs;
static int g_own_set;
static atomic_flag g_sl = ATOMIC_FLAG_INIT;
static void slock(void) { while (atomic_flag_test_and_set_explicit(&g_sl, memory_order_acquire)) plat_sleep_ms(1); }
static void sunlock(void) { atomic_flag_clear_explicit(&g_sl, memory_order_release); }
static void pl32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t gl32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

size_t fc4_lan_sess_encode(uint8_t *o, size_t cap, const fc4_lan_sess *s) {
    size_t ul = strnlen(s->url, sizeof s->url - 1);
    if (s->nprop > FC4_LAN_MAX_PROPS || s->npart > FC4_LAN_MAX_PARTS) return 0;
    if (cap < 34 + ul + 8u * s->nprop + 16u * s->npart) return 0;
    size_t n = 0;
    memcpy(o, "FC4L", 4); o[4] = 1; o[5] = 2; n = 6;
    memcpy(o + n, s->pid, 16); n += 16;
    pl32(o + n, s->type); pl32(o + n + 4, s->id); n += 8;
    o[n++] = s->active ? 1 : 0;
    o[n++] = (uint8_t)ul; memcpy(o + n, s->url, ul); n += ul;
    o[n++] = s->nprop;
    for (int i = 0; i < s->nprop; i++) { pl32(o + n, s->prop[i].id); pl32(o + n + 4, s->prop[i].val); n += 8; }
    o[n++] = s->npart;
    memcpy(o + n, s->part, 16u * s->npart); n += 16u * s->npart;
    return n;
}
int fc4_lan_sess_decode(const uint8_t *p, size_t n, fc4_lan_sess *s) {
    memset(s, 0, sizeof *s);
    if (n < 34 || memcmp(p, "FC4L", 4) || p[4] != 1 || p[5] != 2) return 0;
    size_t o = 6;
    memcpy(s->pid, p + o, 16); o += 16;
    s->type = gl32(p + o); s->id = gl32(p + o + 4); o += 8;
    s->active = p[o++] != 0;
    size_t ul = p[o++];
    if (ul >= sizeof s->url || o + ul + 1 > n) return 0;
    for (size_t i = 0; i < ul; i++) if (p[o + i] < 0x20 || p[o + i] > 0x7e) return 0;
    memcpy(s->url, p + o, ul); o += ul;
    s->nprop = p[o++];
    if (s->nprop > FC4_LAN_MAX_PROPS || o + 8u * s->nprop + 1 > n) return 0;
    for (int i = 0; i < s->nprop; i++, o += 8) { s->prop[i].id = gl32(p + o); s->prop[i].val = gl32(p + o + 4); }
    s->npart = p[o++];
    if (s->npart > FC4_LAN_MAX_PARTS || o + 16u * s->npart != n) return 0;
    memcpy(s->part, p + o, 16u * s->npart);
    return 1;
}
void fc4_lan_sess_publish(const fc4_lan_sess *s) { slock(); g_own = *s; g_own_set = 1; sunlock(); }
void fc4_lan_sess_update(const fc4_lan_sess *s) {
    int neu = 0;
    slock();
    size_t i = 0;
    while (i < g_nrs && g_rs[i].ip != s->ip) i++;         /* je Konsole eine Session */
    if (i == g_nrs) {
        if (g_nrs < FC4_LAN_MAX_PEERS) g_nrs++;
        else { i = 0; for (size_t k = 1; k < g_nrs; k++) if (g_rs[k].last_ms < g_rs[i].last_ms) i = k; }
        neu = 1;
    } else neu = g_rs[i].id != s->id || g_rs[i].active != s->active || g_rs[i].npart != s->npart;
    g_rs[i] = *s;
    sunlock();
    if (neu) fc4_logf("# LAN-Session von %u.%u.%u.%u: id=%u:%u aktiv=%d props=%d teilnehmer=%d url=%s", s->ip & 255, (s->ip >> 8) & 255, (s->ip >> 16) & 255,
        s->ip >> 24, s->type, s->id, s->active, s->nprop, s->npart, s->url);
}
size_t fc4_lan_sess_get(fc4_lan_sess *out, size_t cap, uint64_t now_ms) {
    size_t k = 0;
    slock();
    for (size_t i = 0; i < g_nrs && k < cap; i++)
        if (g_rs[i].active && now_ms - g_rs[i].last_ms <= FC4_LAN_SESS_TTL_MS) out[k++] = g_rs[i];
    sunlock();
    return k;
}

static fc4_lan_pres g_rp[FC4_LAN_MAX_PEERS], g_ownp;
static size_t g_nrp;
static int g_ownp_set;
static int txt_ok(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) if (p[i] < 0x20 || p[i] > 0x7e || p[i] == '"' || p[i] == '\\') return 0; return 1; }
size_t fc4_lan_pres_encode(uint8_t *o, size_t cap, const fc4_lan_pres *p) {
    size_t a = strnlen(p->status, sizeof p->status - 1), b = strnlen(p->data, sizeof p->data - 1);
    if (cap < 8 + a + b) return 0;
    memcpy(o, "FC4L", 4); o[4] = 1; o[5] = 3;
    o[6] = (uint8_t)a; memcpy(o + 7, p->status, a);
    o[7 + a] = (uint8_t)b; memcpy(o + 8 + a, p->data, b);
    return 8 + a + b;
}
int fc4_lan_pres_decode(const uint8_t *in, size_t n, fc4_lan_pres *p) {
    memset(p, 0, sizeof *p);
    if (n < 8 || memcmp(in, "FC4L", 4) || in[4] != 1 || in[5] != 3) return 0;
    size_t a = in[6];
    if (a >= sizeof p->status || 8 + a > n) return 0;
    size_t b = in[7 + a];
    if (b >= sizeof p->data || 8 + a + b != n || !txt_ok(in + 7, a) || !txt_ok(in + 8 + a, b)) return 0;
    memcpy(p->status, in + 7, a); memcpy(p->data, in + 8 + a, b);
    return 1;
}
void fc4_lan_pres_publish(const char *status, const char *data) {
    slock();
    if (status) { memset(g_ownp.status, 0, sizeof g_ownp.status); strncpy(g_ownp.status, status, sizeof g_ownp.status - 1);
        for (char *c = g_ownp.status; *c; c++) if (!txt_ok((const uint8_t *)c, 1)) *c = '?'; }
    if (data && strlen(data) < sizeof g_ownp.data && txt_ok((const uint8_t *)data, strlen(data))) { memset(g_ownp.data, 0, sizeof g_ownp.data); strcpy(g_ownp.data, data); }
    g_ownp_set = 1;
    sunlock();
}
void fc4_lan_pres_update(const fc4_lan_pres *p) {
    size_t i = 0; int neu;
    slock();
    while (i < g_nrp && g_rp[i].ip != p->ip) i++;
    if (i == g_nrp) { if (g_nrp < FC4_LAN_MAX_PEERS) g_nrp++; else i = 0; neu = 1; }
    else neu = strcmp(g_rp[i].data, p->data) != 0;
    g_rp[i] = *p;
    sunlock();
    if (neu) fc4_logf("# LAN-Presence von %u.%u.%u.%u: status=%s gameData=%s", p->ip & 255, (p->ip >> 8) & 255, (p->ip >> 16) & 255, p->ip >> 24, p->status, p->data);
}
int fc4_lan_pres_get(uint32_t ip, fc4_lan_pres *out) {
    int ok = 0;
    slock();
    for (size_t i = 0; i < g_nrp; i++) if (g_rp[i].ip == ip) { *out = g_rp[i]; ok = 1; }
    sunlock();
    return ok;
}

static int g_sock = -1;
static uint32_t g_self_ip;
static uint16_t g_disc_port, g_game_port;
static uint32_t g_session;
static char g_name[17];
static uint64_t g_next_beacon;
static uint32_t g_ucast;
static unsigned g_sent_log;
void fc4_lan_set_self(uint32_t ip_net) { g_self_ip = ip_net; }
void fc4_lan_set_name(const char *name) { if (name && name[0]) { char t[17] = ""; strncpy(t, name, 16); slock(); memcpy(g_name, t, sizeof t); sunlock(); } }
void fc4_lan_set_unicast(uint32_t ip_net) { g_ucast = ip_net; }

int fc4_lan_start(uint16_t disc_port, uint16_t game_port, uint32_t host_session, const char *name) {
    if (g_sock >= 0) return 0;
    g_sock = plat_udp_open(disc_port);
    if (g_sock < 0) { fc4_logf("# LAN-Discovery: Socket auf %u fehlgeschlagen (%d)", disc_port, g_sock); return -1; }
    g_disc_port = disc_port; g_game_port = game_port; g_session = host_session;
    strncpy(g_name, name ? name : "FC4", 16); g_name[16] = 0;
    g_next_beacon = 0;
    fc4_logf("# LAN-Discovery: Port %u, %s", disc_port, host_session ? "Host (Beacon)" : "Client (Suche)");
    return 0;
}

void fc4_lan_poll(void) {
    if (g_sock < 0) return;
    uint64_t now = plat_time_ms();
    if (g_session && now >= g_next_beacon) {
        uint8_t pkt[FC4_LAN_PKT_LEN];
        uint8_t sp[FC4_LAN_SESS_PKT_MAX], pp[300]; size_t sn = 0, pn = 0;
        slock();
        fc4_lan_encode(pkt, g_game_port, g_session, g_name);
        if (g_own_set) sn = fc4_lan_sess_encode(sp, sizeof sp, &g_own);
        if (g_ownp_set) pn = fc4_lan_pres_encode(pp, sizeof pp, &g_ownp);
        sunlock();
        if (pn) {
            plat_udp_broadcast(g_sock, g_disc_port, pp, pn);
            if (g_ucast) plat_udp_sendto(g_sock, g_ucast, g_disc_port, pp, pn);
        }
        if (sn) {
            plat_udp_broadcast(g_sock, g_disc_port, sp, sn);
            if (g_ucast) plat_udp_sendto(g_sock, g_ucast, g_disc_port, sp, sn);
        }
        int rb = plat_udp_broadcast(g_sock, g_disc_port, pkt, sizeof pkt);
        int ru = g_ucast ? plat_udp_sendto(g_sock, g_ucast, g_disc_port, pkt, sizeof pkt) : 0;
        if (g_sent_log < 3) { g_sent_log++; fc4_logf("# LAN-Beacon gesendet: broadcast=%d unicast=%d", rb, ru); }
        g_next_beacon = now + 1000;
    }
    for (int i = 0; i < 32; i++) {
        uint8_t buf[FC4_LAN_SESS_PKT_MAX];
        uint32_t from = 0;
        int n = plat_udp_recv(g_sock, buf, sizeof buf, &from);
        if (n <= 0) break;
        if (g_self_ip && from == g_self_ip) continue;      /* eigener Broadcast */
        fc4_lan_sess rs;
        if (fc4_lan_sess_decode(buf, (size_t)n, &rs)) { rs.ip = from; rs.last_ms = now; fc4_lan_sess_update(&rs); continue; }
        fc4_lan_pres rp;
        if (fc4_lan_pres_decode(buf, (size_t)n, &rp)) { rp.ip = from; rp.last_ms = now; fc4_lan_pres_update(&rp); continue; }
        fc4_lan_peer p;
        if (!fc4_lan_decode(buf, (size_t)n, &p)) continue;
        p.ip = from; p.last_ms = now;
        if (fc4_lan_table_update(&p) == 1)
            fc4_logf("# LAN-Peer gefunden: %u.%u.%u.%u:%u Session=%08x Name=%s", from & 255, (from >> 8) & 255, (from >> 16) & 255, from >> 24, p.game_port, p.session, p.name);
    }
}

void fc4_lan_stop(void) {
    if (g_sock >= 0) plat_udp_close(g_sock);
    g_sock = -1;
}
