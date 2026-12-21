/* p2p_direct-Patch gegen die echten Bytes aus binary/eboot.elf */
#include "../src/hook_engine.h"
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
int fc4_patch_p2p_direct(uint8_t *base);
int main(void) {
    size_t sz = 0x2700000; int bad = 0;
    uint8_t *m = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    static uint8_t ref[0x1000];
    FILE *f = fopen("../binary/eboot.elf", "rb");
    if (!f) { puts("test_p2p: uebersprungen (binary/eboot.elf fehlt)"); return 0; }
    if (m == MAP_FAILED || fseek(f, 0x26f8000 + 0x4000, SEEK_SET) || fread(ref, 1, sizeof ref, f) != sizeof ref) { puts("Vorbereitung fehlgeschlagen"); return 1; }
    memcpy(m + 0x26f8000, ref, sizeof ref);
    if (fc4_patch_p2p_direct(m) != 0) { puts("Patch abgelehnt"); bad++; }
    int diff = 0; for (size_t i = 0; i < sizeof ref; i++) diff += m[0x26f8000 + i] != ref[i];
    if (diff != 1 || m[0x26f88b1] != 0xeb || m[0x26f88b2] != 0x22) { printf("falsche Aenderung (%d Bytes)\n", diff); bad++; }
    if (fc4_patch_p2p_direct(m) != 0) { puts("zweiter Aufruf nicht harmlos"); bad++; }
    m[0x26f88ad] ^= 1; if (fc4_patch_p2p_direct(m) == 0) { puts("falsche Bytes nicht erkannt"); bad++; }
    printf("test_p2p: %s\n", bad ? "FEHLER" : "ok"); return bad != 0;
}
