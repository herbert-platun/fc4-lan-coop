/* Eigene LAN-Discovery (Phase 4): Host sendet UDP-Beacons, Clients sammeln sie in einer Peer-Tabelle.
 * Paket (28 Byte, Netzwerk-Bytefolge): "FC4L" | ver u8=1 | kind u8=1 (Beacon) | game_port u16 | session u32 | name[16] */
#ifndef FC4_LAN_DISC_H
#define FC4_LAN_DISC_H
#include <stddef.h>
#include <stdint.h>

#define FC4_LAN_PKT_LEN 28
#define FC4_LAN_MAX_PEERS 16
#define FC4_LAN_PEER_TTL_MS 120000

typedef struct {
    uint32_t ip;          /* IPv4, Netzwerk-Bytefolge (Absender) */
    uint16_t game_port;   /* Host-Port der Storm-Engine, Host-Bytefolge */
    uint32_t session;     /* Session-Tag, Host-Bytefolge */
    char name[17];
    uint64_t last_ms;
} fc4_lan_peer;

size_t fc4_lan_encode(uint8_t *out, uint16_t game_port, uint32_t session, const char *name);
/* 1 = gueltiger Beacon (Felder in *p, ip/last_ms setzt der Aufrufer), 0 = verwerfen. */
int fc4_lan_decode(const uint8_t *in, size_t n, fc4_lan_peer *p);

/* Peer-Tabelle: Eintrag je (ip, session) anlegen/auffrischen. Rueckgabe: 1 = neu, 0 = aufgefrischt, -1 = voll. */
int fc4_lan_table_update(const fc4_lan_peer *p);
/* Kopiert lebende Peers (juenger als TTL). Rueckgabe = Anzahl. */
size_t fc4_lan_table_get(fc4_lan_peer *out, size_t cap, uint64_t now_ms);
void fc4_lan_table_clear(void);

/* --- Session-Austausch: kind u8=2, variable Laenge, little-endian ab Byte 6.
 * "FC4L" | 1 | 2 | pid[16] | typ u32 | id u32 | aktiv u8 | url u8-Laenge+Bytes | nprop u8 + (id u32, wert u32)* | nteil u8 + pid[16]* */
#define FC4_LAN_MAX_PROPS 32
#define FC4_LAN_MAX_PARTS 8
#define FC4_LAN_SESS_PKT_MAX 700
#define FC4_LAN_SESS_TTL_MS 60000
typedef struct {
    uint32_t ip;                 /* Netzwerk-Bytefolge (Absender) */
    uint8_t pid[16];             /* Host-PID (GUID, Drahtformat) */
    uint32_t type, id;           /* GameSessionKey */
    uint8_t active;
    char url[160];               /* StationURL des Hosts */
    uint8_t nprop; struct { uint32_t id, val; } prop[FC4_LAN_MAX_PROPS];
    uint8_t npart; uint8_t part[FC4_LAN_MAX_PARTS][16];
    uint64_t last_ms;
} fc4_lan_sess;
size_t fc4_lan_sess_encode(uint8_t *out, size_t cap, const fc4_lan_sess *s);
int fc4_lan_sess_decode(const uint8_t *in, size_t n, fc4_lan_sess *s);
/* Eigene Session veroeffentlichen (wird je Sekunde gesendet; inactive => Abmeldung). */
void fc4_lan_sess_publish(const fc4_lan_sess *s);
/* Empfangene fremde Session eintragen / lebende, aktive fremde Sessions kopieren. */
void fc4_lan_sess_update(const fc4_lan_sess *s);
size_t fc4_lan_sess_get(fc4_lan_sess *out, size_t cap, uint64_t now_ms);
/* Presence (kind u8=3): ip | status u8-Laenge+Text | gameData (Base64) u8-Laenge+Text. NULL = Feld unveraendert. */
typedef struct { uint32_t ip; char status[64]; char data[180]; uint64_t last_ms; } fc4_lan_pres;
size_t fc4_lan_pres_encode(uint8_t *out, size_t cap, const fc4_lan_pres *p);
int fc4_lan_pres_decode(const uint8_t *in, size_t n, fc4_lan_pres *p);
void fc4_lan_pres_publish(const char *status, const char *data);
void fc4_lan_pres_update(const fc4_lan_pres *p);
int fc4_lan_pres_get(uint32_t ip, fc4_lan_pres *out);
/* Eigene IP (eigene Broadcasts verwerfen) und tatsaechlicher Spielername fuer den Beacon. */
void fc4_lan_set_self(uint32_t ip_net);
void fc4_lan_set_name(const char *name);

/* Starten/Stoppen der Netzwerkseite. host_session != 0 -> als Host Beacons senden. Port = Discovery-Port (UDP). */
int fc4_lan_start(uint16_t disc_port, uint16_t game_port, uint32_t host_session, const char *name);
/* Zusaetzliches Unicast-Ziel (IPv4, Netzwerk-Bytefolge) fuer Beacons, falls Broadcast verloren geht. 0 = keins. */
void fc4_lan_set_unicast(uint32_t ip_net);
/* Ein Schritt (Beacon senden falls faellig, eingehende Pakete lesen). Fuer Thread oder Hook-Takt. */
void fc4_lan_poll(void);
void fc4_lan_stop(void);
#endif
