/* Host-Test der LAN-Discovery: Codec, Peer-Tabelle, Beacon ueber Loopback. */
#include "../src/lan_disc.h"
#include "../src/platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FEHLER Zeile %d: %s\n", __LINE__, #c); fails++; } } while (0)
int main(void) {
    uint8_t pkt[FC4_LAN_PKT_LEN]; fc4_lan_peer p;
    CHECK(fc4_lan_encode(pkt, 9000, 0xdeadbeef, "Host\x01Spieler-zu-lang") == FC4_LAN_PKT_LEN);
    CHECK(fc4_lan_decode(pkt, sizeof pkt, &p) == 1);
    CHECK(p.game_port == 9000 && p.session == 0xdeadbeef && strlen(p.name) == 16 && p.name[4] == '?');
    CHECK(!fc4_lan_decode(pkt, sizeof pkt - 1, &p));
    pkt[0] = 'X'; CHECK(!fc4_lan_decode(pkt, sizeof pkt, &p)); pkt[0] = 'F';
    fc4_lan_encode(pkt, 1, 0, "x"); CHECK(!fc4_lan_decode(pkt, sizeof pkt, &p)); /* Session 0 */
    /* Tabelle */
    fc4_lan_table_clear();
    fc4_lan_peer a = { .ip = 1, .session = 7, .last_ms = 100 };
    CHECK(fc4_lan_table_update(&a) == 1);
    a.last_ms = 200; CHECK(fc4_lan_table_update(&a) == 0);
    fc4_lan_peer o[4];
    CHECK(fc4_lan_table_get(o, 4, 300) == 1);
    CHECK(fc4_lan_table_get(o, 4, 200 + FC4_LAN_PEER_TTL_MS + 1) == 0);
    for (uint32_t i = 0; i < FC4_LAN_MAX_PEERS; i++) { a.ip = 10 + i; a.last_ms = 1000; fc4_lan_table_update(&a); }
    a.ip = 99; CHECK(fc4_lan_table_update(&a) == -1);
    fc4_lan_table_clear();
    /* Beacon ueber Loopback: derselbe Prozess ist Host und Client (SO_REUSEPORT) */
    setenv("FC4_BCAST", "127.0.0.1", 1);
    CHECK(fc4_lan_start(19004, 9000, 0x1234, "Host1") == 0);
    for (int i = 0; i < 20 && !fc4_lan_table_get(o, 4, plat_time_ms()); i++) { fc4_lan_poll(); plat_sleep_ms(10); }
    size_t k = fc4_lan_table_get(o, 4, plat_time_ms());
    CHECK(k == 1 && o[0].session == 0x1234 && o[0].game_port == 9000 && !strcmp(o[0].name, "Host1"));
    fc4_lan_stop();
    printf(fails ? "%d Fehler\n" : "LAN-Test ok\n", fails);
    return fails != 0;
}
