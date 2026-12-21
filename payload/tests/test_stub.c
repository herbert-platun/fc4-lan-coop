/* Host-Test der lokalen Stubs: liest RV-Pakete (hex, eine Zeile je Paket) von stdin, schreibt "OUT <hex>" je Antwortpaket.
 * Modus "ubi <METHOD> <PFAD>" gibt die Ubi-Antwort aus. Aufruf siehe tools/test_stub_replay.py. */
#include "stub_local.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
static int hexv(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
int main(int argc, char **argv) {
    fc4_stub_start(0x8ac8a8c0u /* 192.168.200.138 -> Test */, "LanPlayer1");
    if (argc >= 4 && !strcmp(argv[1], "ubi")) {
        static char out[20000];
        size_t n = fc4_stub_ubi_answer(argv[2], argv[3], argc > 4 ? argv[4] : "", out, sizeof out);
        fwrite(out, 1, n, stdout);
        return 0;
    }
    static char line[8192];
    while (fgets(line, sizeof line, stdin)) {
        size_t l = strcspn(line, "\r\n");
        if (l < 2) continue;
        static uint8_t pk[4096]; size_t n = l / 2;
        for (size_t i = 0; i < n; i++) pk[i] = (uint8_t)(hexv(line[2 * i]) << 4 | hexv(line[2 * i + 1]));
        static uint8_t out[4][1500]; size_t ol[4];
        int c = fc4_stub_rv_packet(pk, n, out, ol, 4);
        printf("IN\n");
        for (int k = 0; k < c; k++) { printf("OUT "); for (size_t i = 0; i < ol[k]; i++) printf("%02x", out[k][i]); printf("\n"); }
    }
    return 0;
}
