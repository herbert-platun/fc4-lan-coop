#!/usr/bin/env python3
"""Vergleicht eine per FTP zurueckgelesene PRX mit dem Build. GoldHEN-FTP liefert SELF-Dateien entpackt als ELF -> dann Segmente gegen die oelf pruefen.
Aufruf: cmp_prx.py <gelesen> <prx> <oelf>; Exit 0 = gleich."""
import struct, sys
a, p, b = (open(x, 'rb').read() for x in sys.argv[1:4])
if a == p: sys.exit(0)
if a[:4] != b'\x7fELF': sys.exit(1)
def segs(d):
    o, = struct.unpack_from('<Q', d, 32); n, = struct.unpack_from('<H', d, 56)
    return [struct.unpack_from('<IIQQQQQQ', d, o + 56 * i) for i in range(n)]
s, t = segs(a), segs(b)
sys.exit(0 if len(s) == len(t) and all(x[0] == y[0] and x[5] == y[5] and a[x[2]:x[2] + x[5]] == b[y[2]:y[2] + y[5]] for x, y in zip(s, t)) else 1)
