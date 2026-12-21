/* WebApi-Emulation: Session anlegen/lesen, Presence-Austausch, Freundesliste */
#include "../src/hook_engine.h"
#include "../src/lan_disc.h"
#include "../src/platform.h"
#include <stdio.h>
#include <string.h>
static int bad, ok;
#define CHECK(c) do { if (c) ok++; else { bad++; printf("FEHLER Zeile %d: %s\n", __LINE__, #c); } } while (0)
int main(void) {
    static uint8_t b[8192]; static char o[3600];
    fc4_wa_set_self(0x69c8a8c0u, "LanPlayer1");
    /* Body nach 0x1846a40 (Formate 0x2b43b90, 0x2b43bce, 0x2b43c0a) mit Binaerbild voller Nullen */
    const char *bd = "--7341db8eb3e39bdb87a19a069106223c", *js = "{\"sessionType\":\"owner-bind\"}";
    size_t n = (size_t)sprintf((char *)b, "%s\r\n%s\r\n%s\r\n%s%ld\r\n\r\n%s\r\n", bd, "Content-Type:application/json; charset=utf-8", "Content-Description:session-request", "Content-Length:", (long)strlen(js), js);
    n += (size_t)sprintf((char *)b + n, "%s\r\n%s\r\n%s\r\n%s\r\n%s%ld\r\n\r\n", bd, "Content-Type:image/jpeg", "Content-Description:session-image", "Content-Disposition:attachment", "Content-Length:", 1000L);
    memset(b + n, 0, 1000); n += 1000;
    n += (size_t)sprintf((char *)b + n, "\r\n%s\r\n%s\r\n%s\r\n%s\r\n%s%u\r\n\r\n", bd, "Content-Type:application/octet-stream", "Content-Description:session-data", "Content-Disposition:attachment", "Content-Length:", 8u);
    const uint8_t sd[8] = { 0, 0, 0, 1, 0, 0x69, 0, 0xff }; memcpy(b + n, sd, 8); n += 8;
    n += (size_t)sprintf((char *)b + n, "\r\n%s--", bd);
    fc4_wa_answer("/v1/sessions/", 1, b, n, o, sizeof o);
    CHECK(!strcmp(o, "{\"sessionId\":\"FC4L-00000001006900ff-c0a8c869\"}"));
    CHECK(strlen("FC4L-00000001006900ff-c0a8c869") < 0x2d);
    CHECK(fc4_wa_answer("/v1/sessions/FC4L-00000001006900ff-c0a8c869/sessionData", 0, NULL, 0, o, sizeof o) == 8 && !memcmp(o, sd, 8));
    CHECK(fc4_wa_answer("/v1/sessions/FC4L-0000/sessionData", 0, NULL, 0, o, sizeof o) == 2);
    fc4_wa_answer("/v1/sessions/FC4L-00000001006900ff-c0a8c869/members", 1, NULL, 0, o, sizeof o); CHECK(!strcmp(o, "{}"));
    fc4_lan_peer p = { .ip = 0x39c8a8c0u, .session = 1, .last_ms = plat_time_ms(), .name = "Player" }; fc4_lan_table_update(&p);
    fc4_lan_pres s = { .ip = 0x39c8a8c0u, .status = "Koop", .data = "AAAAAQBpAP8=" }, d; uint8_t w[300];
    size_t k = fc4_lan_pres_encode(w, sizeof w, &s); CHECK(k && fc4_lan_pres_decode(w, k, &d) && !strcmp(d.data, s.data));
    for (size_t i = 0; i < k; i++) CHECK(!fc4_lan_pres_decode(w, i, &d));
    fc4_lan_sess q; CHECK(!fc4_lan_sess_decode(w, k, &q));
    fc4_lan_pres_update(&s);
    size_t l = fc4_wa_answer("/v1/users/Player/presence?type=incontext", 0, NULL, 0, o, sizeof o); printf("%s\n", o);
    CHECK(l == strlen(o) && strstr(o, "\"incontextInfoList\":[{") && strstr(o, "\"gameData\":\"AAAAAQBpAP8=\""));
    l = fc4_wa_answer("/v1/users/LanPlayer1/friendList?friendStatus=friend&limit=100", 0, NULL, 0, o, sizeof o); printf("%s\n", o);
    CHECK(l == strlen(o) && strstr(o, "\"size\":1,\"totalResults\":1") && strstr(o, "\"onlineId\":\"Player\"") && !strcmp(o + l - 2, "]}"));
    for (int i = 0; i < 6; i++) { p.ip++; snprintf(p.name, sizeof p.name, "Spieler%d_lang123", i % 10); fc4_lan_table_update(&p); }
    l = fc4_wa_answer("/v1/users/x/friendList?", 0, NULL, 0, o, sizeof o); CHECK(l == strlen(o) && strstr(o, "\"size\":3") && !strcmp(o + l - 2, "]}"));
    fc4_wa_answer("/v1/users/Player/presence?type=primary", 0, NULL, 0, o, sizeof o);
    const char *g = "{\"gameData\":\"QUJD\"}"; fc4_wa_answer("/v1/users/x/presence/gameData?notificationWithData=true", 2, (const uint8_t *)g, strlen(g), o, sizeof o); CHECK(!strcmp(o, "{}"));
    printf("test_wa: %d ok, %d Fehler\n", ok, bad);
    return bad != 0;
}
