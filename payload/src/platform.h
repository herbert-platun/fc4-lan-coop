/* Plattformschicht: alles, was vom Betriebssystem/Loader abhaengt.
 * Backends: plat_host.c (Linux, Tests) und plat_orbis.c (PS4, GoldHEN-Plugin; ungetestet). */
#ifndef FC4_PLATFORM_H
#define FC4_PLATFORM_H
#include <stddef.h>
#include <stdint.h>

/* Ausfuehrbarer, beschreibbarer Speicher im Abstand < 1,5 GB von `hint`; NULL bei Misserfolg. */
void *plat_alloc_exec_near(void *hint, size_t size);
/* Schreibt Code in (ggf. schreibgeschuetzten) ausfuehrbaren Speicher. 0 = ok. */
int plat_write_code(void *dst, const void *src, size_t n);
/* Liest n Bytes ohne Absturz bei ungueltiger Adresse. 1 = ok, 0 = nicht lesbar. */
int plat_try_read(const void *p, void *buf, size_t n);
uint64_t plat_time_ms(void);
uint32_t plat_thread_id(void);
/* Schreibt Logtext an die Senken (Datei, UDP-Syslog, stderr). */
void plat_log_write(const char *buf, size_t n);
/* Startet einen Hintergrund-Thread (Log-Flush). 0 = ok. */
int plat_thread_start(void (*fn)(void *), void *arg);
void plat_sleep_ms(unsigned ms);
/* Ladeadresse der Haupt-eboot (RVA 0 = Ghidra-VA 0). NULL, wenn nicht bestimmbar. */
uint8_t *plat_main_module_base(void);
/* Liest die Konfigdatei (Orbis: /data/fc4_config.txt, Host: $FC4_CONFIG). Rueckgabe = Bytes, 0 = keine Datei. */
size_t plat_read_config(char *buf, size_t cap);
/* Liest eine beliebige Datei (Hot-Reload der Hook-Liste). Rueckgabe = Bytes, 0 = keine Datei/leer. buf wird mit 0 abgeschlossen. */
void plat_install_crash_log(void);
size_t plat_read_file(const char *path, char *buf, size_t cap);
/* Schreibt 8 Byte an dst moeglichst atomar (fuer das Setzen/Entfernen eines Hooks bei laufenden Threads). 0 = ok. */
int plat_patch8(void *dst, const void *src8);
/* Sofort geschriebene Diagnosezeile (ungepuffert, ueberlebt Abstuerze). */
void plat_trace(const char *fmt, ...) __attribute__((format(printf, 1, 2)));


/* UDP-Hilfen fuer die LAN-Discovery. Socket ist nicht-blockierend, broadcastfaehig, an `port` gebunden (SO_REUSEADDR).
 * open: fd >= 0 oder negativer Fehler. recv: Bytes, 0/negativ = nichts da; *from_ip in Netzwerk-Bytefolge. */
int plat_udp_open(uint16_t port);
int plat_udp_broadcast(int fd, uint16_t port, const void *buf, size_t n);
int plat_udp_sendto(int fd, uint32_t ip_net, uint16_t port, const void *buf, size_t n);
int plat_udp_recv(int fd, void *buf, size_t cap, uint32_t *from_ip);
void plat_udp_close(int fd);


/* Lokale Stub-Server (standalone): TCP nicht-blockierend, plus UDP mit Absenderport und lokale IP. */
int plat_tcp_listen(uint16_t port);                         /* fd >= 0 oder negativ */
int plat_tcp_accept(int lfd);                               /* neuer fd (nicht-blockierend) oder -1 */
int plat_tcp_recv(int fd, void *buf, size_t cap);           /* >0 Bytes, 0 = Gegenstelle zu, <0 = nichts da */
int plat_tcp_send(int fd, const void *buf, size_t n);       /* Bytes gesendet (evtl. weniger), <0 = nichts moeglich */
void plat_tcp_close(int fd);
int plat_udp_recv_from(int fd, void *buf, size_t cap, uint32_t *from_ip, uint16_t *from_port);   /* Port in Hostreihenfolge */
uint32_t plat_local_ip(void);                               /* eigene IPv4 (Netzwerk-Bytefolge), 0 = unbekannt */
#endif
