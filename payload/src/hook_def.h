/* Datenstruktur eines Hooks (Zeilen werden von tools/gen_hooks.py erzeugt). */
#ifndef FC4_HOOK_DEF_H
#define FC4_HOOK_DEF_H
#include <stdint.h>

#define FC4_MAX_STEAL 24
#define FC4_MAX_HOOKS 512

typedef struct {
    const char *name;     /* Anzeigename */
    uint32_t rva;         /* Offset relativ zur Ladeadresse (Ghidra-VA, Base 0) */
    uint8_t is_plt;       /* 1 = PLT-Thunk (jmp [GOT]) */
    const char *args;     /* je Argument: x hex, d int32, s C-String, p Zeiger */
    char ret;             /* x d s v */
    uint16_t limit;       /* max. Log-Zeilen pro Hook, 0 = unbegrenzt */
    uint8_t stolen;       /* Anzahl kopierter Bytes (>= 5) */
    uint8_t nfix;         /* Anzahl rip-relativer / rel32-Fixups */
    uint8_t enabled;      /* 0 = vom Generator abgelehnt */
    uint8_t fix_off[3];   /* Offset der disp32 innerhalb der gestohlenen Bytes */
    uint8_t fix_end[3];   /* Offset des Befehlsendes (Bezugspunkt der disp32) */
    uint8_t orig[FC4_MAX_STEAL]; /* erwartete Originalbytes (Versionspruefung) */
    const char *group;    /* Gruppe aus hooks.tsv (fuer die Auswahl per Konfig), kann NULL sein */
} fc4_hook_def;

#endif
