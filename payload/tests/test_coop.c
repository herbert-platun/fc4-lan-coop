/* Zwei-Konsolen-Test: Kind = Konsole A (.57) legt mit echten, aufgezeichneten Requests eine Session an und verschickt sie per LAN-Paket;
 * Eltern = Konsole B (.105) empfaengt sie und beantwortet Suche/Lookup. Prueft Drahtformat, Identitaeten und Abmeldung. */
#include "../src/stub_local.c"
#include "../src/lan_disc.h"
#include <unistd.h>
#include <sys/wait.h>
static int bad, n_ok;
#define CHECK(c) do { if (c) n_ok++; else { bad++; printf("FEHLER Zeile %d: %s\n", __LINE__, #c); } } while (0)
static size_t hex(const char *h, uint8_t *o) { size_t n = strlen(h) / 2; for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (uint8_t)v; } return n; }
static size_t call(const char *m, const uint8_t *rest, size_t rn, uint8_t *pl) {   /* liefert nur die Antwort-Nutzdaten */
    uint8_t q[2048], r[1500]; size_t n = 4;
    n += wstr(q + n, "Proto"); q[n++] = 1; wr32(q + n, 9); n += 4; n += wstr(q + n, m); memcpy(q + n, rest, rn); n += rn;
    size_t k = rmc_handle(q, n, r, sizeof r);
    if (!k) return (size_t)-1;
    CHECK(rd32(r) == k - 4);
    uint8_t f[300]; size_t h = rmc_frame(f, 9, m, NULL, 0, 0);
    memcpy(pl, r + h, k - h); return k - h;
}
static size_t callx(const char *m, const char *h, uint8_t *pl) { uint8_t b[1024]; return call(m, b, hex(h, b), pl); }
static const char *CREATE = "030000000c0047616d6553657373696f6e0001000f0047616d6553657373696f6e4b6579000100090050726f7065727479000100010000000c000000030000000200000004000000000000007800000002000000670000000000000096000000000000008e000000000000008f000000000000008c000000f8ffffff7c000000a05645986500000084d8f7a48d000000000000006900000000000000";
#define KT "010000000f0047616d6553657373696f6e4b6579000100"
static size_t keyed(uint8_t *o, uint32_t id) { size_t n = hex(KT, o); wr32(o + n, 1); wr32(o + n + 4, id); return n + 8; }
int main(void) {
    const uint32_t A = 0x39c8a8c0u, B = 0x69c8a8c0u;   /* 192.168.200.57 / .105 */
    uint8_t pl[1500], q[512], pa[16], pb[16]; int fd[2]; if (pipe(fd)) return 1;
    profile_pid(pa, A); profile_pid(pb, B); CHECK(memcmp(pa, pb, 16));
    if (!fork()) {
        setenv("FC4_BCAST", "127.0.0.1", 1);
        g_ipn = A; snprintf(g_ip, sizeof g_ip, "192.168.200.57");
        const char *u = "prudp:/address=192.168.200.57;port=9000;peerGUID=0000000000000001;punchGUID=;type=2";
        wr32(q, 0); wr32(q + 4, 1); size_t n = 8; n += wstr(q + n, u);
        CHECK(call("GameSessionProtocol::RegisterURLs_V1", q, n, pl) == 0);
        CHECK(callx("GameSessionProtocol::CreateSession_V1", CREATE, pl) == 8);
        uint32_t id = rd32(pl + 4); CHECK(rd32(pl) == 1 && id);
        n = keyed(q, id); wr32(q + n, 1); n += 4; memcpy(q + n, pa, 16); n += 16; wr32(q + n, 0); n += 4;
        CHECK(call("GameSessionProtocol::AddParticipants_V1", q, n, pl) == 0);
        n = keyed(q, id); wr32(q + n, 1); n += 4; memcpy(q + n, pb, 16); n += 16;
        uint8_t q2[512]; size_t n2 = n; memcpy(q2, q, n);
        CHECK(g_sess.npart == 1);
        wr32(q + n, 0); call("GameSessionProtocol::AddParticipants_V1", q, n + 4, pl); CHECK(g_sess.npart == 2);
        call("GameSessionProtocol::RemoveParticipants_V1", q2, n2, pl); CHECK(g_sess.npart == 1 && !memcmp(g_sess.part[0], pa, 16));
        n = keyed(q, id); wr32(q + n, 2); wr32(q + n + 4, 0x67); wr32(q + n + 8, 7); wr32(q + n + 12, 0x999); wr32(q + n + 16, 5);
        CHECK(call("GameSessionProtocol::UpdateSession_V1", q, n + 20, pl) == 0 && g_sess.nprop == 13);
        fc4_lan_sess s;
        CHECK(fc4_lan_start(19104, 9000, 0x1234, "HostA") == 0);
        for (int r = 0; r < 2; r++) {
            size_t c = 0;
            for (int i = 0; i < 200 && !(c = fc4_lan_sess_get(&s, 1, plat_time_ms())) && !r; i++) { fc4_lan_poll(); plat_sleep_ms(5); }
            if (r) { for (int i = 0; i < 300; i++) { fc4_lan_poll(); plat_sleep_ms(5); } c = fc4_lan_sess_get(&s, 1, plat_time_ms()); CHECK(c == 0); break; }
            CHECK(c == 1); if (!c) memset(&s, 0, sizeof s);
            if (write(fd[1], &s, sizeof s) != sizeof s) bad++;
            n = keyed(q, id); call("GameSessionProtocol::AbandonSession_V1", q, n, pl);
        }
        printf("Konsole A: %d ok, %d Fehler\n", n_ok, bad); fflush(stdout); _exit(bad != 0);
    }
    { fc4_lan_sess z; memset(&z, 0, sizeof z); z.nprop = 2; z.prop[0].id = 0x69; z.prop[0].val = 1; z.prop[1].id = 0x8c; z.prop[1].val = 0xfffffff8u; char t[160];
      props_str(t, sizeof t, &z); CHECK(!strcmp(t, "69=1 8c=fffffff8"));
      z.nprop = FC4_LAN_MAX_PROPS; for (int i = 0; i < z.nprop; i++) z.prop[i].id = z.prop[i].val = 0xffffffffu; props_str(t, sizeof t, &z); CHECK(strlen(t) < sizeof t); }
    { fc4_lan_sess z; memset(&z, 0, sizeof z); CHECK(!sess_closed(&z)); z.nprop = 2; z.prop[0].id = 0x78; z.prop[0].val = 2; z.prop[1].id = 0x69; z.prop[1].val = 0;
      CHECK(sess_closed(&z)); z.prop[1].val = 1; CHECK(!sess_closed(&z)); z.prop[1].val = 0; z.prop[0].val = 3; CHECK(!sess_closed(&z)); }
    CHECK(conn_id(A) != conn_id(B) && conn_id(A) == 0x01a8c839u && conn_id(B) == 0x01a8c869u);
    { g_ipn = B; uint8_t rq[256], rs[1360]; const char *u = "prudp:/address=192.168.200.105;port=9103;sid=15"; wr32(rq, 0); wr32(rq + 4, 1); size_t rl = 8 + wstr(rq + 8, u);
      size_t c = call("SimpleAuthenticationProtocol::Register_V1", rq, rl, rs); CHECK(c != (size_t)-1 && rd32(rs) == 0x10001 && rd32(rs + 4) == conn_id(B)); }
    { char c[64]; url_clean(c, sizeof c, "a=1;b=;;c=2;d="); CHECK(!strcmp(c, "a=1;c=2")); url_clean(c, sizeof c, ""); CHECK(!*c); url_clean(c, 8, "a=1;b=23456789"); CHECK(!strcmp(c, "a=1")); }
    fc4_lan_sess s; CHECK(read(fd[0], &s, sizeof s) == sizeof s);
    g_ipn = B; snprintf(g_ip, sizeof g_ip, "192.168.200.105"); strcpy(g_name, "LanPlayer1");
    s.ip = A; s.last_ms = plat_time_ms();
    const char *W = "GameSessionProtocol::SearchSessionsWithParticipants_V1";
    static const char *T4 = "040000000f0047616d6553657373696f6e4b6579000100180047616d6553657373696f6e536561726368526573756c74000100280047616d6553657373696f6e536561726368576974685061727469636970616e7473526573756c74000100090050726f7065727479000100";
    size_t t = hex(T4, q); wr32(q + t, 1); wr32(q + t + 4, 1); memcpy(q + t + 8, pa, 16);
    CHECK(call(W, q, t + 24, pl) == 4 && rd32(pl) == 0);                 /* noch keine Session */
    fc4_lan_sess_update(&s);
    size_t n = call(W, q, t + 24, pl); CHECK(rd32(pl) == 1);
    rdr r = { pl, n, 4, 0 };                                             /* Leser 0x25e9710 nachgebildet */
    CHECK(r32(&r) == 1); uint32_t id = r32(&r); CHECK(id == s.id); CHECK(!memcmp(pl + r.o, pa, 16)); rskip(&r, 16);
    CHECK(r32(&r) == 1); uint32_t l = r16(&r); CHECK(!strcmp((char *)pl + r.o, "prudp:/address=192.168.200.57;port=9000;peerGUID=0000000000000001;type=2") && l == strlen((char *)pl + r.o) + 1); rskip(&r, l);
    uint32_t np = r32(&r); CHECK(np == 13); rskip(&r, 8 * np); CHECK(r32(&r) == 1); CHECK(!memcmp(pl + r.o, pa, 16)); rskip(&r, 16); CHECK(!r.err && r.o == n);
    memcpy(q + t + 8, pb, 16); CHECK(call(W, q, t + 24, pl) == 4 && rd32(pl) == 0);   /* anderer Teilnehmer */
    wr32(q + t + 4, 0); CHECK(call(W, q, t + 8, pl) == 4 && rd32(pl) == 0);
    wr32(q, 0); wr32(q + 4, 1); wr32(q + 8, 1); wr32(q + 12, 0);
    n = call("GameSessionProtocol::SearchSessions_V1", q, 16, pl); CHECK(rd32(pl) == 0 && n == 4);   /* Host hat Koop nicht geoeffnet */
    for (int i = 0; i < s.nprop; i++) if (s.prop[i].id == 0x69) s.prop[i].val = 1;
    fc4_lan_sess_update(&s);
    n = call("GameSessionProtocol::SearchSessions_V1", q, 16, pl); CHECK(rd32(pl) == 1 && n > 100);
    n = keyed(q, id); size_t g = call("GameSessionProtocol::GetSession_V1", q, n, pl); CHECK(g != (size_t)-1 && rd32(pl) == 1 && rd32(pl + 4) == id);
    CHECK(callx("GameSessionProtocol::CreateSession_V1", CREATE, pl) == 8 && rd32(pl + 4) != id);   /* IDs je Konsole verschieden */
    /* Login-GUID == profileId der HTTP-Antwort */
    call("X::LoginWithToken_V2", q, 0, pl); CHECK(!memcmp(pl, pb, 16));
    static char o[20000]; fc4_stub_ubi_answer("POST", "/v2/profiles/sessions", "{\"nameOnPlatform\": \"Player\"}", o, sizeof o);
    CHECK(strstr(o, "44443ac8a869") == NULL && strstr(o, "4444c0a8c869") && strstr(o, "\"Player\""));
    fc4_lan_peer p = { .ip = A, .session = 1, .last_ms = plat_time_ms(), .name = "LanPlayer2" }; fc4_lan_table_update(&p);
    fc4_stub_ubi_answer("GET", "/v2/profiles?nameOnPlatform=LanPlayer2&platformType=psn", "", o, sizeof o); CHECK(strstr(o, "4444c0a8c839") && !strstr(o, "c0a8c869"));
    fc4_stub_ubi_answer("GET", "/v2/profiles?nameOnPlatform=X%2CLanPlayer2%2CY&platformType=psn", "", o, sizeof o); CHECK(strstr(o, "4444c0a8c839"));
    fc4_stub_ubi_answer("GET", "/v2/profiles?nameOnPlatform=LanPlayer22", "", o, sizeof o); CHECK(!strcmp(o, "{\"profiles\": []}"));
    fc4_stub_ubi_answer("GET", "/v2/profiles?userId=00000000-1111-2222-3333-5555c0a8c839", "", o, sizeof o); CHECK(strstr(o, "4444c0a8c839") && !strstr(o, "c0a8c869"));
    fc4_stub_ubi_answer("GET", "/v3/profiles/entities?tags=PS4", "", o, sizeof o); CHECK(strstr(o, "entities"));
    size_t c = fc4_stub_ubi_answer("GET", "/v1/applications/x/configuration", "", o, sizeof o); CHECK(strstr(o, "/v2/profiles\", \"version\": 2")); CHECK(c < 14336 - 200 && !strcmp(o + c - 3, "]}}"));
    uint8_t w[FC4_LAN_SESS_PKT_MAX]; size_t e = fc4_lan_sess_encode(w, sizeof w, &s); fc4_lan_sess d;   /* kaputte Pakete */
    CHECK(e && fc4_lan_sess_decode(w, e, &d)); for (size_t i = 0; i < e; i++) CHECK(!fc4_lan_sess_decode(w, i, &d));
    s.active = 0; fc4_lan_sess_update(&s); CHECK(fc4_lan_sess_get(&d, 1, plat_time_ms()) == 0);
    int st = 1; wait(&st); CHECK(st == 0);
    printf("test_coop (Konsole B): %d ok, %d Fehler\n", n_ok, bad);
    return bad != 0;
}
