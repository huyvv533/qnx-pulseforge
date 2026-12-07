# QNX SDP 8.0 Target Build & Host Verification Makefile
# Toolchain: QNX Software Development Platform (SDP) 8.0 (`qcc`, `mkifs`, `secpolcompile`)
# Supported Targets: x86_64 (`gcc_ntox86_64` for QEMU) and ARM64 (`gcc_ntoaarch64le` for Raspberry Pi 5 / Automotive)

QCC           ?= qcc
MKIFS         ?= mkifs
SECPOLCOMPILE ?= secpolcompile
QNX_ARCH      ?= x86_64

ifeq ($(QNX_ARCH),aarch64le)
  VFLAG := -Vgcc_ntoaarch64le
else
  VFLAG := -Vgcc_ntox86_64
endif

CFLAGS  := $(VFLAG) -Wall -Wextra -O2 -D_QNX_SOURCE -Iinclude
LDFLAGS := $(VFLAG) -lsecpol
BUILD   := build/$(QNX_ARCH)

BINS := $(BUILD)/lidar_resmgr $(BUILD)/fusion_service $(BUILD)/brake_actuator

.PHONY: all verify secpol ifs qemu-x86_64 clean

all: $(BINS) secpol ifs

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/lidar_resmgr: src/lidar_resmgr.c include/adas_ipc.h | $(BUILD)
	$(QCC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BUILD)/fusion_service: src/fusion_service.c include/adas_ipc.h | $(BUILD)
	$(QCC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BUILD)/brake_actuator: src/brake_actuator.c include/adas_ipc.h | $(BUILD)
	$(QCC) $(CFLAGS) $< -o $@ $(LDFLAGS)

secpol: $(BUILD)/secpol.bin
$(BUILD)/secpol.bin: secpol.txt | $(BUILD)
	$(SECPOLCOMPILE) -o $@ $<

ifs: $(BINS) $(BUILD)/secpol.bin qnx8-adas-qemu.build
	QNX_BUILD_DIR=$(BUILD) $(MKIFS) qnx8-adas-qemu.build $(BUILD)/qnx8-adas-qemu.ifs

verify:
	node ../../cli/pulseforge.mjs audit . --sarif $(BUILD)/pulseforge.sarif.json

qemu-x86_64:
	qemu-system-x86_64 -m 1024M -smp 4 -cpu max -kernel $(BUILD)/qnx8-adas-qemu.ifs -nographic -serial mon:stdio

clean:
	rm -rf build
