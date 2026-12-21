#ifndef FC4_LOG_H
#define FC4_LOG_H
#include <stddef.h>

void fc4_log_init(void);
/* printf-artig, thread-sicher, lock-frei (Ringpuffer); bei vollem Puffer wird verworfen. */
void fc4_logf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* Schreibt ausstehende Zeilen an die Plattform-Senke. Wird vom Flush-Thread aufgerufen. */
void fc4_log_flush(void);
unsigned long fc4_log_dropped(void);
void fc4_log_append(const char *path, const char *old_path, const char *buf, size_t n, long max);
void fc4_log_start_flusher(void);
/* Eigener Thread fuer Flush, Tick und Heartbeat; 0 = laeuft, sonst bleibt der inline-Betrieb. */
int fc4_log_start_worker(void);
/* Ohne eigenen Thread: fc4_logf flusht selbst (alle 250 ms) und ruft den Heartbeat alle 5 s. */
void fc4_log_use_inline(void);
/* Wird vom Flush-Thread etwa alle 5 s aufgerufen (Lebenszeichen). */
void fc4_log_set_heartbeat(void (*cb)(void));

void fc4_log_set_tick(void (*cb)(void)); /* wird alle ~250 ms im inline-Flush gerufen (nur bei fc4_log_use_inline) */
#endif
