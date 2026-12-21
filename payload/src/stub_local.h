/* Lokale Ersatzdienste im Plugin (standalone, ohne PC):
 *  - Ubisoft-HTTP-Stub (Port 8080): Konfiguration, Session, Entities, News ... (Portierung von tools/ubi_stub.py)
 *  - Quazal-Rendez-Vous-Stub (UDP 9100): PRUDP v0 + RMC (Portierung von tools/rv_stub.py)
 * Beide laufen nicht-blockierend ueber fc4_stub_poll() (aus dem Tick des Plugins oder einem eigenen Thread). */
#ifndef FC4_STUB_LOCAL_H
#define FC4_STUB_LOCAL_H
#include <stddef.h>
#include <stdint.h>

#define FC4_UBI_PORT 8080
#define FC4_RV_PORT 9100

/* ip_net = eigene IPv4 (Netzwerk-Bytefolge); name = Online-ID fuer die Fantasie-Session. 0 = ok. */
int fc4_stub_start(uint32_t ip_net, const char *name);
void fc4_stub_poll(void);
void fc4_stub_stop(void);

/* Bausteine, einzeln testbar (tests/test_stub.c) */
size_t fc4_stub_ubi_answer(const char *method, const char *path, const char *body, char *out, size_t cap);
/* Verarbeitet ein RV-UDP-Paket; schreibt bis zu max Antwortpakete (je <= 1500 Byte) nach out[i]/outlen[i]; Rueckgabe = Anzahl. */
int fc4_stub_rv_packet(const uint8_t *p, size_t n, uint8_t out[][1500], size_t *outlen, int max);
void fc4_stub_rv_reset(void);                      /* Zustand und Pruefsummenbasen loeschen (Test) */
/* zlib/RC4 (Test) */
int fc4_inflate(const uint8_t *in, size_t n, uint8_t *out, size_t cap);   /* rohes Deflate; Rueckgabe = Bytes oder <0 */
void fc4_rc4(const uint8_t *key, size_t kl, const uint8_t *in, uint8_t *out, size_t n);
#endif
