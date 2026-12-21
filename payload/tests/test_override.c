#define _GNU_SOURCE
#include "../src/hook_engine.h"
#include "../src/log.h"
#include "../src/platform.h"
#include <stdio.h>
#include <string.h>

extern char *g_host_capture;
extern size_t g_host_capture_cap, g_host_capture_len;
extern int t_state(int, int *), t_state_fail(int, int *), t_onlineid(int, void *), t_npid(int, void *), t_avail(int, void *), t_poll(int, int *), t_authcode(int, void *, void *, int *), t_authpoll(int, int *), t_engstart(void *, void *), t_cmpnpid(void *, void *);
static int fails, checks;
#define CHECK(c, m) do { checks++; if (!(c)) { fails++; fprintf(stderr, "FAIL: %s (%s:%d)\n", m, __FILE__, __LINE__); } } while (0)

static fc4_hook_def defs[10];
static void mk(int i, const char *name, void *fn, uint8_t *base) {
    fc4_hook_def *d = &defs[i];
    memset(d, 0, sizeof *d);
    d->name = name; d->rva = (uint32_t)((uint8_t *)fn - base); d->args = "do"; d->ret = 'd';
    d->stolen = 6; d->enabled = 1; d->group = "imp_np";
    memcpy(d->orig, fn, 6);
}

int main(void) {
    static char cap[1 << 16];
    g_host_capture = cap; g_host_capture_cap = sizeof cap;
    fc4_log_init();
    uint8_t *base = (uint8_t *)((uintptr_t)t_state & ~0xFFFull) - 0x1000;
    mk(0, "sceNpGetState", t_state, base);
    mk(1, "sceNpOther", t_state_fail, base);
    mk(2, "sceNpGetOnlineId", t_onlineid, base);
    mk(3, "sceNpGetNpId", t_npid, base);
    mk(4, "sceNpCheckNpAvailability", t_avail, base);
    mk(5, "sceNpPollAsync", t_poll, base);
    mk(6, "sceNpAuthGetAuthorizationCode", t_authcode, base);
    mk(7, "sceNpAuthPollAsync", t_authpoll, base);
    mk(8, "Storm_EngineStart", t_engstart, base);
    mk(9, "NpUtil_CmpNpId", t_cmpnpid, base); defs[9].args = "xx";
    int out = 0;
    CHECK(t_state(7, &out) == 0 && out == 1, "Original liefert 1");
    fc4_engine_cfg cfg = { .patch = 1, .limit = 1, .np_state = 2 };
    strcpy(cfg.online_id, "LanTest");
    cfg.np_avail = 1; cfg.np_auth = 1; cfg.lan_flag = 1;
    CHECK(fc4_engine_install(defs, 10, base, &cfg) == 10, "10 Hooks installiert");
    for (int i = 0; i < 5; i++) {      /* Limit 1: Override muss auch ueber das Logzeilenlimit hinaus wirken */
        out = 0;
        CHECK(t_state(7, &out) == 0 && out == 2, "sceNpGetState meldet 2 (Override, auch nach Limit)");
    }
    out = 0;
    CHECK(t_state_fail(7, &out) == (int)0x80550001 && out == 1, "anderer Hook und Fehlercode bleiben unveraendert");
    unsigned char ob[40];
    memset(ob, 0xAA, sizeof ob);
    CHECK(t_onlineid(7, ob) == 0, "OnlineId: SIGNED_OUT wird zu 0");
    CHECK(memcmp(ob, "LanTest\0\0\0\0\0\0\0\0\0", 16) == 0 && ob[16] == 0 && ob[19] == 0 && ob[20] == 0xAA, "OnlineId: 20 Byte geschrieben, Rest unberuehrt");
    memset(ob, 0xAA, sizeof ob);
    CHECK(t_npid(7, ob) == 0 && memcmp(ob, "LanTest", 8) == 0 && ob[35] == 0 && ob[36] == 0xAA, "NpId: 36 Byte, Rest Null");
    int res = 99;
    CHECK(t_poll(0x20000009, &res) == (int)0x80550003 && res == 7, "PollAsync fuer fremde Anfrage bleibt unveraendert");
    CHECK(t_avail(0x20000001, NULL) == 0, "CheckNpAvailability: Fehler wird zu Erfolg");
    res = 99;
    CHECK(t_poll(0x20000001, &res) == 0 && res == 0, "PollAsync schliesst die gefaelschte Anfrage mit Ergebnis 0 ab");
    res = 99;
    CHECK(t_poll(0x20000001, &res) == (int)0x80550003 && res == 7, "gefaelschte Anfrage nur einmal");
    unsigned char ac[0x90]; int iss = 55;
    memset(ac, 0xAA, sizeof ac);
    CHECK(t_authcode(0x10000001, NULL, ac, &iss) == 0 && memcmp(ac, "FC4LANDUMMY", 11) == 0 && ac[0x87] == 0 && ac[0x88] == 0xAA && iss == 0, "AuthCode: Fehler -> Dummy-Code (0x88 Byte), issuer 0");
    res = 99;
    CHECK(t_authpoll(0x10000001, &res) == 0 && res == 0, "AuthPollAsync schliesst die Dummy-Anfrage ab");
    res = 99;
    CHECK(t_authpoll(0x10000001, &res) == (int)0x80550003 && res == 7, "Dummy-Anfrage nur einmal");
    { char a[36] = "LanPlayer1", b[36] = "LanPlayer1", c[36] = "Player", z[36] = ""; b[30] = 5;
      for (int i = 0; i < 3; i++) CHECK(t_cmpnpid(a, b) == 0, "CmpNpId: gleicher Name gilt als gleich (auch nach Limit)");
      CHECK(t_cmpnpid(a, c) == (int)0x80550605 && t_cmpnpid(z, z) == (int)0x80550605, "CmpNpId: andere oder leere Namen bleiben ungleich"); }
    static unsigned char ec[0x250];
    CHECK(t_engstart(NULL, ec) == 1, "lan_flag: Engine sieht LAN-Flag 1 bei Modus 0");
    memset(ec, 0, sizeof ec); ec[0x78] = 2;
    CHECK(t_engstart(NULL, ec) == 0 && ec[0x199] == 0, "lan_flag: bei Modus 2 keine Aenderung");
    fc4_log_flush();
    CHECK(strstr(cap, "LAN-Flag=0 -> 1 (Override)") != NULL, "Log zeigt LAN-Flag");
    CHECK(strstr(cap, "(lokale ID") != NULL, "Log zeigt lokale ID");
    CHECK(strstr(cap, "out[1]=1 -> 2 (Override)"), "Log zeigt Originalwert und Override");
    CHECK(fc4_engine_calls(0) == 5, "Aufrufzaehler");
    printf("%d/%d Pruefungen ok\n", checks - fails, checks);
    return fails ? 1 : 0;
}
