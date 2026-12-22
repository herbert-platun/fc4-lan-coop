# Reverse engineering notes

The essential findings behind this plugin. Game: Far Cry 4, **CUSA00462 v01.08**.

**Addresses** are virtual addresses in the decrypted `eboot` with image base 0, as Ghidra shows them. They equal the offset from the load address at runtime, and the `rva` column in [hooks.tsv](../payload/hooks.tsv). In the ELF file, the same byte is at `address + 0x4000`, which matters when you use raw `objdump`.

**Evidence:** *live* = observed on a console, *static* = read from the code only.

## 1. The binary

- Stripped, no section headers (program headers only), type `ET_SCE_DYNEXEC`. Ghidra takes a long time to import it and some function boundaries are wrong.
- Imports are NID based: the first 8 bytes of `SHA-1(name + salt)`, byte-reversed, Base64 with `+-`, 11 characters. Resolving them from a name list gives the PLT thunks in [thunks.tsv](../payload/thunks.tsv).
- Engine: Ubisoft Dunia. The class names that survive (e.g. `CSessionUPlayWinProvider`) come from its own RTTI.
- Log function: `0x2607920`, printf style. A good first hook.

## 2. Network stack

| Layer | Used for | Entry points |
|---|---|---|
| sceNp / NpWebApi / NpMatching2 | PSN login, PSN sessions, presence, friends | auth job `0x27d31d0`, WebApi executor `0x1819310`, Matching2 wrappers `0x1823070`-`0x182ab60` |
| UbiServices SDK (HTTPS, own OpenSSL, pinning) | account, configuration, profiles | URL registry `0x27e6950`, config parser `0x27e1b40` |
| Quazal Rendez-Vous (PRUDP over UDP) | game login, **matchmaking** | `Facade::Login` `0x25840d0`, `GameSessionProtocol` `0x25e42ef`-`0x25e88d8` |
| Storm (Ubisoft P2P) | the actual co-op traffic, UDP 9000 | engine start `0x2616f50`, connect `0x26f86d0` |

For co-op, matchmaking goes through **Rendez-Vous**, not through NpMatching2. PSN sessions and presence are used alongside it.

## 3. UbiServices configuration (live)

The URL of the Rendez-Vous server comes from `GET .../configuration`. What the parser needs:

- Each `resources` / `gatewayResources` entry must have **`name`, `url` and `version`**. An entry missing one is dropped without any visible error (parser `0x27da3f0`, check `0x27e65b0`). The symptom is a later request to `http://?type=...`.
- `featuresSwitches` is an array of `{name, value}`, not an object.
- The Rendez-Vous entry is `FC4C_PS4_DEFAULT` (also sent as `FC4C_PS4`), with a URL like `prudp:/address=<ip>;port=<port>`. It is not clear which config section the game reads it from, so the stub puts it in several.
- Looking up a friend's profile needs a `profiles` resource with **version 2**.

## 4. PRUDP / RMC wire format (live)

PRUDP **v0**, but with a **4-byte checksum**, not the 1 byte that public documentation of other titles describes.

```
src u8 | dst u8 | type/flags u8 (type = low 3 bits) | session u8 | signature u32 | seq u16
  SYN/CONNECT: + connection signature u32
  DATA:        + fragment id u8
  HAS_SIZE:    + size u16
payload | checksum u32
```

- Parser: `PacketIn::Parse` `0x25b2220`.
- Checksum = `base[stream type] + sum of little-endian u32 words` of everything before it, zero-padded. The stub derives `base` from the client's first packet, so no access key is needed.
- DATA payload: RC4 (key `CD&ML`) over `counter u8 + zlib stream`. A stored (uncompressed) zlib block is accepted.
- RMC: `u32 size | string protocol | u8 type (1 = request) | ...`. A response carries `u8 status (1 = ok)`, `u32 call id`, the method name and the data. Strings are `u16 length` (including NUL) + bytes.
- Login chain: `LoginWithToken_V2` -> `Register_V1` -> locale, tips, VIP info, golden tickets -> game session calls.

## 5. Matchmaking and joining (live)

- A search result is: session key (type, id), host PID, list of station URLs, list of `(u32 id, u32 value)` properties.
- The guest does **not** call `JoinSession`. It searches (or calls `GetSession_V1`), then joins the host URL **directly through Storm**.
- Session properties seen on the wire: `0x69` co-op open (0/1), `0x78` session kind, `0x8c` access type.
- The host accepts joins only after co-op has been opened (`0x97d7f0`, from the online menu). Otherwise the answer is "Not accepting new peers".
- The story also gates co-op (`E_SESSION_ERROR_JOIN_FAILED_NOT_ENOUGH_COOP_PROGRESS`).

## 6. Four traps that block a LAN join

Each one looks like a generic matchmaking or connection failure.

| Symptom | Cause | Fix in the plugin |
|---|---|---|
| Endless "Finding a game", no packet leaves | `link::Connect` `0x26f86d0` picks NAT punch, and the punch server is gone | one-byte patch at `0x26f88b1` (`je` -> `jmp`), config `p2p_direct=1` |
| SYN sent to `0.0.0.0:0` | the URL parser `0x25a47b0` stops at the first empty value, so `punchGUID=;type=2` loses `type` | drop empty URL fields |
| "Already connected and still not timeout" | both consoles got connection id 1 from `Register_V1`; the game builds the player id and peerGUID from it (`0x5e38a6`) | derive a unique id from the console's IP |
| A new WebApi context per request until all requests fail | `sceNpCmpNpId` rejects the locally made NpId | compare the names when both are equal and not empty |

## 7. Loader differences

| | PS4 (GoldHEN) | PS5 (OnionHEN) |
|---|---|---|
| Load time | before the game starts | about 3 s after, game threads already run |
| Memory for trampolines | works as allocated | needs an explicit `sceKernelMprotect(PROT_ALL)`, else the first jump into it crashes |
| `sceNpAuthGetAuthorizationCode` | fails offline | can **succeed** against real PSN, so the dummy code must replace it every time |

Because of the late load, requests the game makes in the first seconds on PS5 are not intercepted.

Replacing a plugin file in place on the PS4 kept the old code active. Upload under a new name and rename, as `tools/deploy.sh` does.

## 8. Method that worked

1. Static map from strings and NIDs to wrappers (Ghidra).
2. Log-only hooks that check the original bytes before patching.
3. A hot-reloaded hook list (`hot_reload.c`) to probe a running game without a restart.
4. Local stubs, tested on the PC (`make -C payload test`) before going to a console.

Keep every override the plugin **needs** in `hooks.tsv`. One that lived only in the hot list was lost when the list changed, and broke presence and PSN joins.

## 9. Open

- PS5 joining a PS4 host, leave and rejoin, long sessions.
- Battles of Kyrat: the PvP VIP query is not solved.
- Ubisoft rewards and arena profiles get empty answers.
- Closed sessions are now filtered from search results. How the game reacts to zero hits is untested.
