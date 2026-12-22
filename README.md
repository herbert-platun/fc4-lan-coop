# fc4-lan-coop

Far Cry 4 co-op over your local network, without Ubisoft or PSN servers. One plugin runs on both a PS4 (GoldHEN) and a PS5 (OnionHEN). No PC is needed while playing.

The plugin answers the game's online requests (login, matchmaking, sessions, presence) locally inside the console and finds the other console by UDP broadcast.

**Unofficial hobby project for interoperability on your own consoles. Not affiliated with Ubisoft or Sony. This repository contains no game files; you need your own copy of the game.**

## Status

| What | State |
|---|---|
| Online menu, quit, saves | works |
| Co-op: PS4 joins a PS5 host | works |
| Co-op: PS5 joins a PS4 host | not tested |
| Leaving and rejoining, long sessions | not tested |
| Battles of Kyrat (PvP) | not working yet |
| Ubisoft rewards, arena profiles | empty answers |

Tested with **CUSA00462 v01.08** only, on PS4 Pro FW 9.00 (GoldHEN) and PS5 FW 11.00 (OnionHEN). The hooks use fixed addresses: other versions or regions will not work. The plugin checks the original bytes before each hook and skips those that do not match.

## Install

1. Build `fc4_payload.prx` (see below).
2. Copy the files to each console, for example by FTP:

   | | PS4 (GoldHEN) | PS5 (OnionHEN) |
   |---|---|---|
   | Plugin | `/data/GoldHEN/plugins/fc4_payload.prx` | `/data/OnionHEN/sprx/fc4_payload.prx` |
   | Config | `/data/fc4_config.txt` | `/data/fc4_config.txt` |
   | Loader entry | `/data/GoldHEN/plugins.ini` | `/data/OnionHEN/sprx/catalog.ini` |

   `tools/deploy.sh ps4 <ip> <online_id>` uploads plugin and config and verifies them. Add the loader entry by hand once.
3. Loader entry on PS4:

   ```ini
   [CUSA00462]
   /data/GoldHEN/plugins/fc4_payload.prx
   ```

   On PS5, add the contents of [config/ps5_catalog.ini](config/ps5_catalog.ini).
4. Set a **different `online_id` on each console** in `fc4_config.txt`.

## Play

1. Both consoles must be in the same network (UDP broadcast on port 9004 must get through).
2. Host: load the game and **open co-op in the online menu**. Otherwise the session stays closed and does not show up in the search.
3. Guest: search for a co-op game, or join through the friends list.

## Config

The defaults in [config/fc4_config.txt](config/fc4_config.txt) are the tested ones. All keys are documented at the top of [payload_main.c](payload/src/payload_main.c).

- `mode=dry` only checks the addresses and changes nothing.
- `np_auth=1` gives the game a dummy login code. Keep `local_stub=2` with it, so that the code never leaves the console.

The log is `/data/fc4_payload.log`. At 8 MB it moves to `fc4_payload.log.old` and starts again. It contains your online ID and local IP addresses, so check it before you share it.

## Build (Linux)

Needs clang, lld, the [OpenOrbis PS4 Toolchain](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain) and the [GoldHEN Plugins SDK](https://github.com/GoldHEN/GoldHEN_Plugins_SDK).

```bash
make -C payload test
make -C payload orbis OO=/path/to/OpenOrbis/PS4Toolchain GH=/path/to/GoldHEN_Plugins_SDK
```

The result is `payload/build/fc4_payload.prx`. Add `LOG_IP=<pc-ip>` to also send the log live by UDP (port 9998).

The hook table is already generated. Only if you change `payload/hooks.tsv` do you need your own decrypted `binary/eboot.elf` and `python3 -I tools/gen_hooks.py`. Without that file, one test (`test_p2p`) is skipped.

## Layout

- `payload/src/hook_engine.c`: hooks and local PSN answers
- `payload/src/stub_local.c`: local Ubisoft services (login, sessions, matchmaking)
- `payload/src/lan_disc.c`: console discovery and session exchange
- `payload/tests/`: tests that run on the PC
- [docs/REVERSE_ENGINEERING.md](docs/REVERSE_ENGINEERING.md): how the game's online code works (research notes)

Code comments are in German.
