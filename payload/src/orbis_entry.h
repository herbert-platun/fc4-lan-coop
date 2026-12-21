#ifndef FC4_ORBIS_ENTRY_H
#define FC4_ORBIS_ENTRY_H
#include <stdint.h>
void fc4_orbis_set_base(uint8_t *b);
void fc4_early_note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
int fc4_payload_start(uint8_t *base);
void fc4_payload_stop(void);
#endif
