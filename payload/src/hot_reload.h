/* Hot-Reload der Hook-Liste: das Plugin liest regelmaessig eine Textdatei (Orbis: /data/fc4_hooks_dyn.txt) und
 * installiert/aendert/schaltet Hooks zur Laufzeit, ohne Neustart des Spiels. Die Zeilen berechnet tools/hotload.py
 * (Befehlsgrenzen, Fixups, Originalbytes); das Plugin prueft die Bytes im laufenden Prozess nochmals.
 *   # Kommentar
 *   OFF                           schaltet alle Hot-Hooks ab (Datei bleibt liegen)
 *   H name rva is_plt args ret limit stolen nfix fo0,fo1,fo2 fe0,fe1,fe2 orighex group dump
 *     args "-" = keine, group/dump "-" = leer; dump z. B. "0,1+148" (Arg 0; Arg 1 -> *(a1+0x148)) */
#ifndef FC4_HOT_RELOAD_H
#define FC4_HOT_RELOAD_H
#include <stddef.h>

void fc4_hot_init(const char *path);
/* Alle ~1 s pruefen, ob sich die Datei geaendert hat; wenn ja, anwenden. Billig genug fuer den Log-Tick. */
void fc4_hot_poll(void);
/* Datei-Inhalt direkt anwenden (Tests). Rueckgabe: Anzahl erfolgreich gesetzter/geaenderter Hooks. */
int fc4_hot_apply_text(char *text);
#endif
