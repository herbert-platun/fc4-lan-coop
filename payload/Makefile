# Host-Test der Hook-Engine (clang/gcc); PS4-Build braucht ein SDK und ist hier nicht enthalten.
CC ?= clang
CFLAGS = -O1 -g -Wall -Wextra -std=gnu11 -fno-omit-frame-pointer
SRC = src/hook_engine.c src/log.c src/plat_host.c src/lan_disc.c src/hot_reload.c
all: test
table:
	python3 -I ../tools/gen_hooks.py
build/test_engine: $(SRC) src/hook_asm.S tests/test_engine.c tests/targets.S src/*.h
	mkdir -p build
	$(CC) $(CFLAGS) -no-pie -o $@ $(SRC) src/hook_asm.S tests/test_engine.c tests/targets.S -lpthread
build/test_override: $(SRC) src/hook_asm.S tests/test_override.c tests/targets2.S src/*.h
	mkdir -p build
	$(CC) $(CFLAGS) -no-pie -o $@ $(SRC) src/hook_asm.S tests/test_override.c tests/targets2.S -lpthread
build/test_p2p: $(SRC) src/hook_asm.S tests/test_p2p.c src/*.h
	mkdir -p build
	$(CC) $(CFLAGS) -no-pie -o $@ $(SRC) src/hook_asm.S tests/test_p2p.c -lpthread
build/test_lan: $(SRC) src/hook_asm.S tests/test_lan.c src/*.h
	mkdir -p build
	$(CC) $(CFLAGS) -no-pie -o $@ $(SRC) src/hook_asm.S tests/test_lan.c -lpthread
build/test_hot: $(SRC) src/hook_asm.S tests/test_hot.c tests/targets.S src/*.h
	mkdir -p build
	$(CC) $(CFLAGS) -no-pie -o $@ $(SRC) src/hook_asm.S tests/test_hot.c tests/targets.S -lpthread
build/test_stub: src/stub_local.c src/lan_disc.c src/log.c src/plat_host.c tests/test_stub.c src/*.h
	mkdir -p build
	$(CC) $(CFLAGS) -Isrc -no-pie -o $@ src/stub_local.c src/lan_disc.c src/log.c src/plat_host.c tests/test_stub.c -lpthread
build/test_coop: src/stub_local.c src/lan_disc.c src/log.c src/plat_host.c tests/test_coop.c src/*.h
	mkdir -p build
	$(CC) $(CFLAGS) -Isrc -no-pie -o $@ src/lan_disc.c src/log.c src/plat_host.c tests/test_coop.c -lpthread
build/test_wa: $(SRC) src/hook_asm.S tests/test_wa.c src/*.h
	mkdir -p build
	$(CC) $(CFLAGS) -no-pie -o $@ $(SRC) src/hook_asm.S tests/test_wa.c -lpthread
build/test_log: src/log.c src/log.h src/platform.h tests/test_log.c
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_log.c -lpthread
test: build/test_log build/test_wa build/test_coop build/test_stub build/test_engine build/test_override build/test_lan build/test_hot build/test_p2p
	./build/test_log
	./build/test_p2p
	./build/test_coop
	./build/test_wa
	./build/test_hot
	./build/test_lan
	./build/test_engine
	./build/test_override
# Nur Uebersetzungspruefung des Payload-Einstiegs gegen die generierte Tabelle
check-main: src/hook_table.gen.h
	mkdir -p build
	$(CC) $(CFLAGS) -c -o build/payload_main.o src/payload_main.c
clean:
	rm -rf build

# --- PS4-Plugin (OpenOrbis-Toolchain + GoldHEN Plugin SDK, siehe ../sdk) ---
OO ?= $(abspath ../sdk/oo/OpenOrbis/PS4Toolchain)
GH ?= $(abspath ../sdk/goldhen_sdk)
OCFLAGS = -mstackrealign --target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables -c -O1 -std=gnu11 -Wall -Wextra \
  $(if $(LOG_IP),-DFC4_LOG_IP='"$(LOG_IP)"') -D__USE_KLOG__ -DDEBUG=0 -isysroot $(OO) -isystem $(OO)/include -I$(GH)/include -Isrc
OBJ = build/orbis
orbis: build/fc4_payload.prx
$(OBJ)/%.o: src/%.c src/*.h
	@mkdir -p $(OBJ)
	clang $(OCFLAGS) -o $@ $<
$(OBJ)/hook_asm.o: src/hook_asm.S
	@mkdir -p $(OBJ)
	clang --target=x86_64-pc-freebsd12-elf -fPIC -c -o $@ $<
$(OBJ)/sdk_%.o: $(GH)/source/%.c
	@mkdir -p $(OBJ)
	clang $(OCFLAGS) -o $@ $<
$(OBJ)/crtprx.o: $(GH)/crt/crtprx.c
	@mkdir -p $(OBJ)
	clang -target x86_64-pc-linux-gnu -ffreestanding -nostdlib -fno-builtin -fPIC -isysroot $(OO) -isystem $(OO)/include -c -o $@ $<
ORBJS = $(OBJ)/stub_local.o $(OBJ)/hook_engine.o $(OBJ)/log.o $(OBJ)/lan_disc.o $(OBJ)/hot_reload.o $(OBJ)/plat_orbis.o $(OBJ)/payload_main.o $(OBJ)/orbis_entry.o $(OBJ)/hook_asm.o \
  $(OBJ)/crtprx.o
LD_ORBIS ?= $(shell command -v ld.lld || echo $(HOME)/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld -flavor gnu)
build/fc4_payload.elf: $(ORBJS)
	$(LD_ORBIS) -m elf_x86_64 -pie --script $(OO)/link.x -e _init --eh-frame-hdr -L$(OO)/lib $(ORBJS) -o $@ \
	  -lSceLibcInternal -lkernel -lSceSysmodule -lSceNet
build/fc4_payload.prx: build/fc4_payload.elf
	OO_PS4_TOOLCHAIN=$(OO) $(OO)/bin/linux/create-fself -in=$< -out=build/fc4_payload.oelf --lib=$@ --paid 0x3800000000000011
