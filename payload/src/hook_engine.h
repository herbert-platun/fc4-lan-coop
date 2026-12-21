#ifndef FC4_HOOK_ENGINE_H
#define FC4_HOOK_ENGINE_H
#include "hook_def.h"
#include <stddef.h>
#include <stdint.h>

typedef struct { uint64_t rax, rdi, rsi, rdx, rcx, r8, r9, r11; } fc4_regs;

/* Installiert alle aktivierten Hooks aus defs[0..n). base = Ladeadresse der Zielmodul.
 * cfg = NULL: alle patchen. Rueckgabe: Anzahl installierter (bzw. im Trockenlauf geprueft passender) Hooks. Jeder Hook wird vorher gegen defs[i].orig geprueft. */
typedef struct {
    int patch;          /* 0 = Trockenlauf (nur Bytes pruefen, nichts schreiben), 1 = patchen */
    unsigned first;     /* 0 = alle ausgewaehlten, sonst nur die ersten N */
    unsigned limit;     /* Standard-Logzeilenlimit je Hook, wenn hooks.tsv keines vorgibt (0 = unbegrenzt) */
    char online_id[17]; /* lokale Online-ID fuer LAN (sceNpGetOnlineId/sceNpGetNpId bei SIGNED_OUT), leer = aus */
    int np_avail;       /* 1: sceNpCheckNpAvailability / sceNpPollAsync melden Erfolg, wenn PSN offline ist (nur LAN-Test) */
    int np_ops;         /* 1: die NP-Operationen 'Verfuegbarkeit' und 'Kinderschutz' des Spiels werden beim Start direkt mit Erfolg abgeschlossen (nur LAN-Test) */
    int np_auth;        /* 1: sceNpAuthGetAuthorizationCode liefert bei Fehler einen lokalen Dummy-Code, sceNpAuthPollAsync schliesst diese Anfrage ab (nur LAN-Test) */
    int np_state;       /* >0: sceNpGetState meldet diesen Zustand (2 = angemeldet) statt des echten (nur LAN-Test) */
    int rv_login;       /* 1: RV-Angemeldet-Pruefung (0x5e72d0) liefert true, GameSession-Aufrufe (Create/Search/RegisterURLs) liefern false (nur LAN-Test, Phase 3) */
    char ubi_stub[40];  /* "ip:port": alle Ubisoft-HTTP(S)-URLs (sceHttpCreateConnectionWithURL/CreateRequestWithURL) werden auf http://ip:port umgeschrieben; leer = aus */
    int p2p_direct;     /* 1: P2P-Verbindungen immer direkt (Reach) statt ueber den nicht mehr vorhandenen NAT-Punch-Server oeffnen */
    int np_sess;        /* 1: PSN-Session-Operationen (anlegen/beitreten/Daten) echt gegen die WebApi-Emulation laufen lassen; Fehler werden als Erfolg abgeschlossen */
    int webapi_emu;     /* 1: sceNpWebApi-Anfragen werden lokal beantwortet (Freundesliste leer usw.), kein PSN noetig (nur LAN) */
    int lan_flag;       /* 1: LAN-Modus in der Storm-Konfiguration erlauben (cfg+0x199), nur wenn Modus 0 */
    int trace;          /* 1 = vor jedem Patch Zeile loggen und sofort flushen (findet Absturzstelle) */
    char groups[160];   /* ",gruppe1,gruppe2," ; leer = alle */
} fc4_engine_cfg;

size_t fc4_engine_install(const fc4_hook_def *defs, size_t n, uint8_t *base, const fc4_engine_cfg *cfg);
/* Zaehler pro Hook ins Log schreiben. */
void fc4_engine_dump(void);
unsigned fc4_engine_calls(size_t idx);
unsigned long fc4_engine_total_calls(void);
size_t fc4_engine_installed_count(void);
int fc4_engine_is_installed(size_t idx);

/* Hot-Reload (nach fc4_engine_install im Patchmodus). def: vom Generator berechnete Hook-Beschreibung, dump_spec z. B. "0,1+148" (Argument, +hex-Offset dereferenzieren).
 * Rueckgabe: 1 neu, 2 geaendert, 0 unveraendert, <0 Fehler (msg). prune schaltet alle Hot-Hooks ab, die nicht in names stehen. */
int fc4_engine_hot_set(const fc4_hook_def *def, const char *dump_spec, char *msg, size_t cap);
int fc4_engine_hot_prune(const char *const *names, size_t n);

/* Assembler-Einsprung (hook_common.S); r11d = Hook-ID. */
extern void fc4_hook_common(void);

/* WebApi-Emulation: Antwort auf eine Anfrage (Rueckgabe = Laenge, evtl. binaer) und eigene Identitaet. */
size_t fc4_wa_answer(const char *path, int method, const uint8_t *body, size_t len, char *o, size_t cap);
void fc4_wa_set_self(uint32_t ip_net, const char *name);
#endif
