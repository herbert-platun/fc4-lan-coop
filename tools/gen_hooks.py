#!/usr/bin/env python3
"""Erzeugt aus payload/hooks.tsv die Hook-Tabelle fuer das Payload.

Pro Hook wird der Funktionsanfang in binary/eboot.elf mit objdump zerlegt:
  * Befehlsgrenzen -> Anzahl zu "stehlender" Bytes (>= 5, fuer jmp rel32)
  * rip-relative Operanden und call/jmp rel32 innerhalb der gestohlenen Bytes
    werden als Fixups erfasst (Position der disp32 wird gegen objdump geprueft)
  * nicht umlagerbare Befehle (kurze Spruenge, ret zu frueh, unbekannte Formen) -> Hook abgelehnt
Ausgabe: payload/src/hook_table.gen.h und payload/build/hook-liste.md
Aufruf:  python3 -I tools/gen_hooks.py
"""
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ELF = os.path.join(ROOT, 'binary', 'eboot.elf')
FILE_BIAS = 0x4000          # Datei-Offset = VA + 0x4000
MAX_STEAL = 24
MIN_STEAL = 5

def run_objdump(off):
    out = subprocess.run(
        ['objdump', '-D', '-b', 'binary', '-mi386:x86-64', '-M', 'intel',
         '--start-address=0x%x' % off, '--stop-address=0x%x' % (off + 40), ELF],
        capture_output=True, text=True, check=True).stdout
    insns = []
    for line in out.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*(.*)$', line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw = bytes.fromhex(m.group(2).replace(' ', ''))
        text = m.group(3).strip()
        if not text and insns:          # Fortsetzungszeile eines langen Befehls
            insns[-1]['raw'] += raw
            continue
        insns.append({'addr': addr, 'raw': raw, 'text': text})
    return insns

def analyse(rva):
    """-> dict(ok, reason, stolen, orig(bytes), fixups[(disp_off, end_off)], insns)"""
    off = rva + FILE_BIAS
    insns = run_objdump(off)
    res = {'ok': False, 'reason': '', 'stolen': 0, 'orig': b'', 'fixups': [], 'insns': []}
    if not insns:
        res['reason'] = 'objdump lieferte nichts'
        return res
    pos = 0
    fix = []
    used = []
    for ins in insns:
        n = len(ins['raw'])
        text = ins['text']
        mnem = text.split()[0] if text else ''
        if mnem in ('(bad)', ''):
            res['reason'] = 'ungueltiger Befehl bei +0x%x' % pos
            return res
        needs_fix = 'rip' in text
        is_rel = bool(re.match(r'^(call|jmp|j[a-z]+)$', mnem)) and not re.search(r'(\[|r[a-z0-9]+$)', text.split(None, 1)[1] if len(text.split(None, 1)) > 1 else '')
        raw = ins['raw']
        if is_rel and not needs_fix:
            op = raw[0]
            if op in (0xe8, 0xe9) and n == 5:
                needs_fix = True
            elif op == 0x0f and n == 6 and 0x80 <= raw[1] <= 0x8f:
                needs_fix = True
            else:
                res['reason'] = 'kurzer/unbekannter relativer Sprung "%s" bei +0x%x' % (text, pos)
                return res
        if needs_fix:
            m = re.search(r'#\s*0x([0-9a-f]+)', text)
            target = int(m.group(1), 16) if m else None
            if is_rel and target is None:
                m2 = re.search(r'\b0x([0-9a-f]+)\s*$', text)
                target = int(m2.group(1), 16) if m2 else None
            if target is None:
                res['reason'] = 'rip-Operand ohne Zieladresse "%s"' % text
                return res
            disp = int.from_bytes(raw[-4:], 'little', signed=True)
            if ins['addr'] + n + disp != target:
                res['reason'] = 'disp32 nicht am Befehlsende ("%s")' % text
                return res
            fix.append((pos + n - 4, pos + n))
            if len(fix) > 3:
                res['reason'] = 'mehr als 3 Fixups'
                return res
        if mnem in ('ret', 'retn', 'int3', 'ud2', 'hlt') and pos + n < MIN_STEAL:
            res['reason'] = 'Funktion kuerzer als %d Bytes (%s bei +0x%x)' % (MIN_STEAL, mnem, pos)
            return res
        used.append(ins)
        pos += n
        if pos >= MIN_STEAL:
            break
    if pos < MIN_STEAL or pos > MAX_STEAL:
        res['reason'] = 'Gestohlene Laenge %d ausserhalb %d..%d' % (pos, MIN_STEAL, MAX_STEAL)
        return res
    # Fixups, die ueber das Ende der gestohlenen Bytes hinausragen, gibt es nicht (Befehle sind komplett).
    with open(ELF, 'rb') as f:
        f.seek(off)
        orig = f.read(pos)
    res.update(ok=True, stolen=pos, orig=orig, fixups=fix, insns=[i['text'] for i in used])
    return res

def load_thunks():
    d = {}
    with open(os.path.join(ROOT, 'payload', 'thunks.tsv')) as f:
        next(f)
        for line in f:
            a, n = line.rstrip('\n').split('\t')
            d[n] = int(a, 16)
    return d

def parse_hooks(thunks):
    hooks = []
    seen = set()
    autos = []
    with open(os.path.join(ROOT, 'payload', 'hooks.tsv')) as f:
        for ln, line in enumerate(f, 1):
            line = line.rstrip('\n')
            if not line.strip() or line.startswith('#'):
                continue
            if line.startswith('@auto-plt'):
                autos.append(line.split(None, 1)[1].strip())
                continue
            c = line.split('\t')
            if len(c) < 7:
                sys.exit('hooks.tsv:%d: zu wenige Spalten' % ln)
            rva_s, name, kind, args, ret, limit, group = c[:7]
            note = c[7] if len(c) > 7 else ''
            if rva_s.startswith('plt:'):
                rva = thunks[rva_s[4:]]
                kind = 'p'
            else:
                rva = int(rva_s, 16)
            if args == '-':
                args = ''
            if len(args) > 12 or any(ch not in 'xdspo' for ch in args):
                sys.exit('hooks.tsv:%d: ungueltige args "%s"' % (ln, args))
            if ret not in 'xdsv' or len(ret) != 1:
                sys.exit('hooks.tsv:%d: ungueltige ret "%s"' % (ln, ret))
            if name in seen:
                sys.exit('hooks.tsv:%d: doppelter Name %s' % (ln, name))
            seen.add(name)
            hooks.append(dict(rva=rva, name=name, kind=kind, args=args, ret=ret,
                              limit=int(limit), group=group, note=note))
    have_rva = {h['rva'] for h in hooks}
    for rx in autos:
        r = re.compile(rx)
        for n, a in sorted(thunks.items(), key=lambda kv: kv[1]):
            if r.match(n) and a not in have_rva and n not in seen:
                if n.startswith('sceNpMatching2'): grp = 'imp_m2'
                elif n.startswith('sceNpWebApi'): grp = 'imp_webapi'
                elif n.startswith('sceNp'): grp = 'imp_np'
                elif n.startswith('sceNet'): grp = 'imp_net'
                else: grp = 'imp_http'
                hooks.append(dict(rva=a, name=n, kind='p', args='xxxxxx', ret='d', limit=0,
                                  group=grp, note='auto-plt'))
                have_rva.add(a)
                seen.add(n)
    return hooks

def c_bytes(b, n):
    return ', '.join('0x%02x' % x for x in (b + bytes(n - len(b))))

def main():
    thunks = load_thunks()
    hooks = parse_hooks(thunks)
    ok = rej = 0
    for h in hooks:
        a = analyse(h['rva'])
        h['an'] = a
        if a['ok']:
            ok += 1
        else:
            rej += 1
    # --- C-Header ---
    out = ['/* GENERIERT von tools/gen_hooks.py aus payload/hooks.tsv - nicht von Hand aendern. */',
           '#ifndef FC4_HOOK_TABLE_GEN_H', '#define FC4_HOOK_TABLE_GEN_H',
           '#include "hook_def.h"', '',
           'static const fc4_hook_def fc4_hook_defs[] = {']
    n_enabled = 0
    for h in hooks:
        a = h['an']
        fx = a['fixups'] + [(0, 0)] * (3 - len(a['fixups']))
        out.append('  { "%s", 0x%x, %d, "%s", \'%s\', %d, %d, %d, %d, {%s}, {%s}, {%s}, "%s" }, /* %s */' % (
            h['name'], h['rva'], 1 if h['kind'] == 'p' else 0, h['args'], h['ret'], h['limit'],
            a['stolen'] if a['ok'] else 0, len(a['fixups']), 1 if a['ok'] else 0,
            ', '.join(str(x[0]) for x in fx), ', '.join(str(x[1]) for x in fx),
            c_bytes(a['orig'], MAX_STEAL), h['group'], h['group']))
        n_enabled += 1 if a['ok'] else 0
    out += ['};', '#define FC4_HOOK_COUNT (sizeof(fc4_hook_defs) / sizeof(fc4_hook_defs[0]))', '#endif', '']
    with open(os.path.join(ROOT, 'payload', 'src', 'hook_table.gen.h'), 'w') as f:
        f.write('\n'.join(out))
    # --- Markdown ---
    md = ['# Hook-Liste (generiert)', '',
          'Quelle: `payload/hooks.tsv`, Analyse der Funktionsanfaenge in `binary/eboot.elf` durch `tools/gen_hooks.py`.',
          'RVA = Ghidra-VA (Image-Base 0); Laufzeitadresse = Ladeadresse der eboot + RVA.',
          '', '**%d Hooks, %d einsetzbar, %d abgelehnt.**' % (len(hooks), ok, rej), '',
          'Spalte "Stolen" = Bytes, die der Trampolin kopiert (Fixups = rip-relative/rel32-Befehle, werden zur Laufzeit angepasst).',
          'Abgelehnte Hooks werden vom Payload nicht installiert (Grund siehe Tabelle).', '']
    groups = []
    for h in hooks:
        if h['group'] not in groups:
            groups.append(h['group'])
    for g in groups:
        md += ['## %s' % g, '', '| RVA | Name | Args | Ret | Stolen | Fixups | Status | Anmerkung |', '|---|---|---|---|---|---|---|---|']
        for h in [x for x in hooks if x['group'] == g]:
            a = h['an']
            st = 'ok' if a['ok'] else 'ABGELEHNT: ' + a['reason']
            md.append('| 0x%x | `%s` | `%s` | %s | %s | %d | %s | %s |' % (
                h['rva'], h['name'], h['args'] or '-', h['ret'], a['stolen'] if a['ok'] else '-',
                len(a['fixups']), st, h['note']))
        md.append('')
    os.makedirs(os.path.dirname(os.path.join(ROOT, 'payload', 'build', 'hook-liste.md')), exist_ok=True)
    with open(os.path.join(ROOT, 'payload', 'build', 'hook-liste.md'), 'w') as f:
        f.write('\n'.join(md))
    print('Hooks: %d, einsetzbar: %d, abgelehnt: %d' % (len(hooks), ok, rej))
    for h in hooks:
        if not h['an']['ok']:
            print('  ABGELEHNT 0x%x %s: %s' % (h['rva'], h['name'], h['an']['reason']))

if __name__ == '__main__':
    main()
