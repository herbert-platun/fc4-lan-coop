#include "hook_engine.h"
#include "hook_table.gen.h"
#include "lan_disc.h"
#include "hot_reload.h"
#include "log.h"
#include "platform.h"
#include "stub_local.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef FC4_HOT_PATH
#define FC4_HOT_PATH "/data/fc4_hooks_dyn.txt"   /* Host-Tests setzen es per -DFC4_HOT_PATH */
#endif

/* Konfig (Textdatei, eine Zeile je Eintrag):
 *   mode=dry|patch   dry = nur Bytes pruefen (Standard, wenn keine Datei da ist), patch = Hooks setzen
 *   groups=a,b,c     nur diese Gruppen aus hooks.tsv (z. B. matching2,rendezvous,gamesession); leer = alle
 *   first=N          nur die ersten N passenden Hooks
 *   np_state=2       sceNpGetState meldet "angemeldet" (nur LAN-Test; 0/fehlt = echter Zustand)
 *   online_id=Name   lokale Online-ID (3-16 Zeichen) fuer LAN; ersetzt nur den Fehler SIGNED_OUT bei sceNpGetOnlineId/sceNpGetNpId
 *   np_avail=1       sceNpCheckNpAvailability meldet Erfolg (statt "offline"), sceNpPollAsync schliesst diese Anfrage ab (nur LAN-Test)
 *   np_ops=1         die NP-Operationen "Verfuegbarkeit" und "Kinderschutz" des Spiels sofort mit Erfolg abschliessen (nur LAN-Test; ersetzt deren Start-Funktion)
 *   np_auth=1        sceNpAuthGetAuthorizationCode liefert bei Fehler einen lokalen Dummy-Code (nur LAN-Test; der Code ist wertlos und darf nicht an externe Server gehen)
 *   lan_flag=1       P2P-Engine mit erlaubtem LAN-Modus starten (setzt nur das lokale Flag cfg+0x199)
 *   ubi_stub=ip:port Ubisoft-HTTP(S)-URLs auf http://ip:port umleiten (lokaler Stub; np_auth nur damit verwenden)
 *   rv_login=1       RV-Angemeldet-Pruefung true, GameSession-Create/Search/RegisterURLs false (nur LAN-Test)
 *   p2p_direct=1     P2P-Verbindungen direkt oeffnen statt ueber den NAT-Punch-Server
 *   np_sess=1        PSN-Session-Operationen (Koop) echt gegen die WebApi-Emulation laufen lassen (braucht webapi_emu=1)
 *   lan_disc=PORT    eigene LAN-Discovery auf UDP-Port PORT starten (Client: sucht, loggt Peers)
 *   lan_host=HEX     zusaetzlich als Host Beacons mit diesem Session-Tag senden (z. B. fc4a0001)
 *   lan_peer=IP      Beacons zusaetzlich per Unicast an diese IP senden
 *   limit=N          max. Logzeilen je Hook (Standard 200, 0 = unbegrenzt)
 *   trace=1          vor jedem Patch Zeile loggen und sofort flushen (zeigt die Absturzstelle)
 */
static uint32_t g_lan_ucast; static int g_lan_port; static unsigned g_lan_host;
static int g_lan_on;
static int g_stub_mode;   /* 0 = aus, 1 = Poll im Tick, 2 = eigener Thread */
static volatile int g_stub_run;
static void stub_thread(void *arg) { (void)arg; while (g_stub_run) { fc4_stub_poll(); plat_sleep_ms(2); } }
extern volatile int fc4_stage;
static int g_log_thread = 1;   /* log_thread=0: Log wieder im Spiel-Thread schreiben */
static void tick(void) { fc4_stage = 4; if (g_lan_on) fc4_lan_poll(); if (g_stub_mode == 1) fc4_stub_poll(); fc4_stage = 5; fc4_hot_poll(); fc4_stage = 3; }
static void parse_cfg(fc4_engine_cfg *c) {
    static char buf[1024];
    plat_trace("P1 parse_cfg start");
    memset(c, 0, sizeof *c);
    c->limit = 200;
    plat_trace("P2 vor plat_read_config");
    size_t n = plat_read_config(buf, sizeof buf);
    plat_trace("P3 plat_read_config -> %d", (int)n);
    if (!n) { plat_trace("P4 keine Konfig"); fc4_logf("# keine Konfig -> Trockenlauf"); plat_trace("P5 geloggt"); return; }
    for (char *line = strtok(buf, "\r\n"); line; line = strtok(NULL, "\r\n")) {
        if (!strncmp(line, "mode=", 5)) c->patch = !strncmp(line + 5, "patch", 5);
        else if (!strncmp(line, "first=", 6)) c->first = (unsigned)atoi(line + 6);
        else if (!strncmp(line, "online_id=", 10)) { strncpy(c->online_id, line + 10, 16); c->online_id[16] = 0; }
        else if (!strncmp(line, "np_ops=", 7)) c->np_ops = atoi(line + 7);
        else if (!strncmp(line, "np_auth=", 8)) c->np_auth = atoi(line + 8);
        else if (!strncmp(line, "lan_flag=", 9)) c->lan_flag = atoi(line + 9) != 0;
        else if (!strncmp(line, "np_avail=", 9)) c->np_avail = atoi(line + 9);
        else if (!strncmp(line, "np_state=", 9)) c->np_state = atoi(line + 9);
        else if (!strncmp(line, "ubi_stub=", 9)) { strncpy(c->ubi_stub, line + 9, sizeof c->ubi_stub - 1); }
        else if (!strncmp(line, "np_sess=", 8)) c->np_sess = atoi(line + 8);
        else if (!strncmp(line, "log_thread=", 11)) g_log_thread = atoi(line + 11);
        else if (!strncmp(line, "p2p_direct=", 11)) c->p2p_direct = atoi(line + 11);
        else if (!strncmp(line, "webapi_emu=", 11)) c->webapi_emu = atoi(line + 11);
        else if (!strncmp(line, "local_stub=", 11)) g_stub_mode = atoi(line + 11);
        else if (!strncmp(line, "rv_login=", 9)) c->rv_login = atoi(line + 9) != 0;
        else if (!strncmp(line, "lan_disc=", 9)) g_lan_port = atoi(line + 9);
        else if (!strncmp(line, "lan_peer=", 9)) { unsigned a[4] = {0}; if (sscanf(line + 9, "%u.%u.%u.%u", &a[0], &a[1], &a[2], &a[3]) == 4) g_lan_ucast = a[0] | (a[1] << 8) | (a[2] << 16) | ((uint32_t)a[3] << 24); }
        else if (!strncmp(line, "lan_host=", 9)) g_lan_host = (unsigned)strtoul(line + 9, NULL, 16);
        else if (!strncmp(line, "limit=", 6)) c->limit = (unsigned)atoi(line + 6);
        else if (!strncmp(line, "trace=", 6)) c->trace = atoi(line + 6) != 0;
        else if (!strncmp(line, "groups=", 7)) { c->groups[0] = ','; strncat(c->groups, line + 7, sizeof c->groups - 3); strcat(c->groups, ","); }
    }
    fc4_logf("# Konfig-Koop: np_sess=%d webapi_emu=%d", c->np_sess, c->webapi_emu);
    fc4_logf("# Konfig: mode=%s first=%u trace=%d np_state=%d np_avail=%d np_ops=%d np_auth=%d lan_flag=%d rv_login=%d groups=%s", c->patch ? "patch" : "dry", c->first, c->trace, c->np_state, c->np_avail, c->np_ops, c->np_auth, c->lan_flag, c->rv_login, c->groups[0] ? c->groups : "(alle)");
    if (c->ubi_stub[0]) fc4_logf("# Ubi-Stub: %s", c->ubi_stub);
}

static void heartbeat(void) {
    static unsigned long last;
    unsigned long t = fc4_engine_total_calls();
    fc4_logf("# alive: Hooks=%zu Aufrufe=%lu (+%lu) verworfene Logzeilen=%lu", fc4_engine_installed_count(), t, t - last, fc4_log_dropped());
    last = t;
}

/* Gemeinsamer Einstieg; das Backend (GoldHEN module_start / Host-Test) ruft ihn auf. */
int fc4_payload_start(uint8_t *base) {
    plat_trace("S1 log_init");
    fc4_log_init();
    fc4_log_set_heartbeat(heartbeat);
    fc4_log_use_inline(); /* kein eigener Thread (Verdacht: Absturz durch Thread im Spielprozess) */
    plat_trace("S2 Log ohne Thread");
    plat_install_crash_log();
    if (!base) base = plat_main_module_base();
    fc4_logf("# FC4-LAN-Payload (Phase 2: nur Logging) base=%p hooks=%zu", (void *)base, (size_t)FC4_HOOK_COUNT);
    fc4_log_flush();
    plat_trace("S4 erste Logzeile geflusht");
    if (!base) { fc4_logf("# keine Basisadresse, nichts installiert"); fc4_log_flush(); return -1; }
    fc4_engine_cfg cfg;
    plat_trace("S5 vor parse_cfg");
    parse_cfg(&cfg);
    if (g_stub_mode > 0) {   /* standalone: Ubi- und RV-Dienste lokal im Plugin; Ubi-Umleitung auf die eigene IP */
        uint32_t ip = plat_local_ip();
        if (!ip) ip = 0x0100007fu;   /* 127.0.0.1 */
        fc4_wa_set_self(ip, NULL);
        if (fc4_stub_start(ip, cfg.online_id[0] ? cfg.online_id : NULL) == 0) {
            snprintf(cfg.ubi_stub, sizeof cfg.ubi_stub, "%u.%u.%u.%u:%d", ip & 255, (ip >> 8) & 255, (ip >> 16) & 255, ip >> 24, FC4_UBI_PORT);
            fc4_logf("# Ubi-Stub (lokal): %s", cfg.ubi_stub);
            if (g_stub_mode == 2) { g_stub_run = 1; if (plat_thread_start(stub_thread, NULL) != 0) { g_stub_run = 0; g_stub_mode = 1; fc4_logf("# Stub-Thread fehlgeschlagen -> Tick"); } }
        } else { fc4_logf("# lokaler Stub konnte nicht starten"); g_stub_mode = 0; fc4_stub_stop(); }
        fc4_log_flush();
    }
    plat_trace("S6 Konfig: patch=%d first=%u trace=%d", cfg.patch, cfg.first, cfg.trace);
    fc4_log_flush();
    plat_trace("S7 vor engine_install");
    size_t n = fc4_engine_install(fc4_hook_defs, FC4_HOOK_COUNT, base, &cfg);
    plat_trace("S8 engine_install -> %d", (int)n);
    fc4_log_flush();
    if (g_lan_port > 0) {
        fc4_lan_set_unicast(g_lan_ucast);
        g_lan_on = fc4_lan_start((uint16_t)g_lan_port, 9000, g_lan_host, cfg.online_id[0] ? cfg.online_id : "FC4-PS4") == 0;
        fc4_log_flush();
    }
    if (cfg.patch && n) {
        fc4_hot_init(FC4_HOT_PATH);
        fc4_logf("# hot: Hot-Reload aktiv, Datei %s (Abfrage ca. 1x/s)", FC4_HOT_PATH);
    }
    fc4_log_set_tick(tick);
    if (g_log_thread) fc4_logf("# Log-Thread: %s", fc4_log_start_worker() == 0 ? "laeuft" : "fehlgeschlagen -> inline");
    return n ? 0 : -1;
}

void fc4_payload_stop(void) {
    g_stub_run = 0;
    if (g_stub_mode) fc4_stub_stop();
    fc4_engine_dump();
    fc4_log_flush();
}
