/* Loader-unabhaengige Huelle: crtprx.c ruft module_start/module_stop. Es werden nur Standard-
 * Kernel-Aufrufe benutzt (keine GoldHEN-Syscalls). Aktiv nur fuer Far Cry 4 (CUSA00462).
 * Jede Stufe meldet sich per UDP (fc4_early_note), damit sich Ladeprobleme eingrenzen lassen. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
extern int *__error(void);
#define fc4_errno (*__error())
#include <fcntl.h>
#include <unistd.h>
#include <orbis/libkernel.h>
#include "orbis_entry.h"

#define FC4_TITLE_ID "CUSA00462"

static uint32_t g_text_size;
static uint8_t *find_eboot_base(void) {
    OrbisKernelModule mods[256];
    size_t cnt = 0;
    fc4_early_note("vor sceKernelGetModuleList");
    int r = sceKernelGetModuleList(mods, 256, &cnt);
    fc4_early_note("sceKernelGetModuleList: ret=0x%x count=%d", r, (int)cnt);
    if (r != 0 || cnt == 0) return NULL;
    uint8_t *first = NULL, *found = NULL;
    for (size_t i = 0; i < cnt && i < 256; i++) {
        OrbisKernelModuleInfo mi;
        memset(&mi, 0, sizeof mi);
        mi.size = sizeof mi;
        if (i < 3) fc4_early_note("vor GetModuleInfo[%d] handle=%d", (int)i, (int)mods[i]);
        int q = sceKernelGetModuleInfo(mods[i], &mi);
        if (q != 0 || mi.segmentCount == 0) { fc4_early_note("  modul[%d] info ret=0x%x", (int)i, q); continue; }
        if (i < 8) fc4_early_note("  modul[%d] %.40s seg0=%p size=0x%x", (int)i, mi.name, mi.segmentInfo[0].address, mi.segmentInfo[0].size);
        if (!first) { first = (uint8_t *)mi.segmentInfo[0].address; g_text_size = mi.segmentInfo[0].size; }
        if (!found && strstr(mi.name, "eboot")) { found = (uint8_t *)mi.segmentInfo[0].address; g_text_size = mi.segmentInfo[0].size; }
    }
    return found ? found : first;
}

static void probe_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0) { fc4_early_note("Datei-Test %s: open fehlgeschlagen errno=%d", path, fc4_errno); return; }
    (void)write(fd, "fc4 probe\n", 10);
    close(fd);
    fc4_early_note("Datei-Test %s: ok", path);
}

__attribute__((force_align_arg_pointer)) int module_start(size_t args, const void *argp) {
    fc4_early_note("module_start aufgerufen args=%d argp=%p (Build " __DATE__ " " __TIME__ ")", (int)args, argp);
    probe_file("/data/fc4_probe.txt");
    uint8_t *base = find_eboot_base();
    fc4_early_note("Hauptmodul base=%p textsize=0x%x", (void *)base, (unsigned)g_text_size);
    if (!base) { fc4_early_note("keine Basisadresse -> inaktiv"); return 0; }
    /* Far Cry 4 v01.08: eboot-Text 0x304d168 Bytes (auf Seitengrenze gerundet 0x3050000). Anderes Spiel -> nichts tun. */
    if (g_text_size < 0x3040000u || g_text_size > 0x3060000u) { fc4_early_note("Textgroesse passt nicht zu Far Cry 4 -> inaktiv"); return 0; }
    fc4_orbis_set_base(base);
    fc4_early_note("vor fc4_payload_start");
    int r = fc4_payload_start(base);
    fc4_early_note("fc4_payload_start -> %d", r);
    return 0; /* Fehler nie an den Loader melden */
}

__attribute__((force_align_arg_pointer)) int module_stop(size_t args, const void *argp) {
    (void)args; (void)argp;
    fc4_early_note("module_stop");
    fc4_payload_stop();
    return 0;
}
