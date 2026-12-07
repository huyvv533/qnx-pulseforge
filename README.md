# QNX PulseForge 8.0

> **Deterministic Microkernel IPC Send-Hierarchy Deadlock Verifier, Priority-Inheritance Auditor, `secpol` Least-Privilege Security Policy Compiler & `mkifs` `.build` Boot Race Inspector for QNX SDP 8.0**

- **Live Interactive Studio:** https://huyvv533.github.io/qnx-pulseforge/
- **Interactive QNX 8.0 Engineering Codelab:** https://huyvv533.github.io/qnx-pulseforge/codelab.html
- **Target OS & Toolchain:** **QNX Software Development Platform (SDP) 8.0** (*QNX Everywhere* — `procnto-smp-instr`, `qcc -Vgcc_ntox86_64` / `-Vgcc_ntoaarch64le`, `mkifs`, `secpolcompile`)
- **Target Execution Environments:** **QEMU `x86_64`** (`qemu-system-x86_64`) & **ARM64 (`aarch64le` / Raspberry Pi 5)** + Host CLI (`Windows`, `macOS`, `Linux`)
- **License:** `MIT`

---

## 1. Why QNX PulseForge 8.0 Exists

In **QNX OS 8.0**, drivers, sensor pipelines, and file systems execute as memory-isolated user-space processes outside the `procnto-smp-instr` microkernel, coordinating through synchronous **Native Message Passing** (`MsgSend` / `MsgReceive` / `MsgReply`), asynchronous 40-byte **Pulses** (`MsgSendPulse`), **Resource Managers** (`resmgr_attach`, `/dev/...` pathname space), **Mandatory Security Policies** (`secpol` / `secpolcompile`), and **IFS Boot Scripts** (`mkifs` `.build`).

Standard C/C++ compilers (`qcc`) compile each binary in isolation and cannot detect cross-process microkernel hazards that cause field lockups or privilege escalations in automotive (`ISO 26262`) and medical (`IEC 62304`) systems:

1. **Synchronous `MsgSend()` Send-Hierarchy Deadlocks (`QNX-IPC-001`):** Because `MsgSend()` blocks the caller in `STATE_SEND` / `STATE_REPLY` until `MsgReply()`, any cyclic `MsgSend()` chain across processes (`lidar_resmgr -> fusion_service -> brake_actuator -> lidar_resmgr`) deterministically deadlocks every thread in the ring.
2. **Disabled Microkernel Priority Inheritance (`QNX-IPC-002`):** Passing `_NTO_CHF_FIXED_PRIORITY` to `ChannelCreate()` disables QNX message-driven priority inheritance, exposing `SCHED_FIFO` priority-63 safety loops to unbounded priority inversion.
3. **Unbounded Physical Memory & Unlocked Capabilities (`QNX-SECPOL-001` / `002` / `003`):** Calling `procmgr_ability(..., PROCMGR_AID_MEM_PHYS, ...)` without `PROCMGR_AOP_SUBRANGE` BAR bounds (or omitting `__secpol_Locked;` in `secpol.txt`) permits arbitrary physical RAM access after dropping root.
4. **`mkifs` `.build` Boot Race Conditions & Unlocked Policy (`QNX-IFS-001` / `002`):** Spawning `name_open()` / `open("/dev/...")` clients in `[+script]` before the server's `waitfor` barrier causes intermittent boot failures, while omitting `secpolpush -l` leaves kernel security policy mutable.

---

## 2. Evidence of QNX 8.0 Usage & Repository Layout

| Path | QNX 8.0 Component / API Connection |
|---|---|
| `targets/qnx8-adas-safety/Makefile` | Cross-compiles QNX 8.0 target binaries with `qcc -Vgcc_ntox86_64` (QEMU) or `qcc -Vgcc_ntoaarch64le` (ARM64), compiles `secpol.bin` via `secpolcompile`, builds `qnx8-adas-qemu.ifs` via `mkifs`, and boots `qemu-system-x86_64`. |
| `targets/qnx8-adas-safety/include/adas_ipc.h` | QNX `<sys/neutrino.h>` & `<sys/iomsg.h>` message envelopes (`struct _pulse hdr`) and `_PULSE_CODE_MINAVAIL` pulse codes. |
| `targets/qnx8-adas-safety/src/lidar_resmgr.c` | QNX 8.0 Resource Manager (`ChannelCreate`, `dispatch_create_channel`, `iofunc_func_init`, `resmgr_attach("/dev/adas/lidar0")`, `SchedSet(SCHED_FIFO)`, 4 KiB subrange-locked `procmgr_ability(PROCMGR_AID_MEM_PHYS)`). |
| `targets/qnx8-adas-safety/src/fusion_service.c` | QNX 8.0 native IPC server/client (`name_attach("adas_fusion")`, `name_open("adas_brake")`, `MsgReceive`, `MsgSend`, `MsgReply`). |
| `targets/qnx8-adas-safety/src/brake_actuator.c` | Priority-63 safety actuator emitting non-blocking `MsgSendPulse(..., SIGEV_PULSE_PRIO_INHERIT, ...)` feedback to break synchronous `STATE_SEND` cycles. |
| `targets/qnx8-adas-safety/qnx8-adas-qemu.build` | `mkifs` x86_64 BIOS boot image launching `procnto-smp-instr`, `secpolpush /proc/boot/secpol.bin`, ordered `on -T <domain>_t` services with `waitfor` barriers, and `secpolpush -l`. |
| `targets/qnx8-adas-safety/secpol.txt` | QNX 8.0 mandatory security policy (`type`, `allow_attach`, `allow_link`, bounded `nonroot:mem_phys:0xfe204000-0xfe204fff`, `__secpol_Locked;`). |
| `targets/qnx8-adas-safety/repros/buggy_cyclic_deadlock.c` | Counterexample reproducer demonstrating `QNX-IPC-001`, `QNX-IPC-002`, and `QNX-SECPOL-001`. |
| `src/engine/pulseforgeCore.mjs` & `cli/pulseforge.mjs` | Zero-dependency Node.js host static analyzer, deadlock cycle detector, auto-remediation codemod, `secpol.txt` compiler, and OASIS SARIF `2.1.0` exporter. |
| `public/codelab.html` | 6-step interactive QNX 8.0 Codelab teaching deadlock-free `MsgSendPulse` refactoring, priority inheritance, `secpolcompile`, and QEMU IFS boot. |

---

## 3. Build & Run Instructions

### A. Host Developer Tooling & CLI Verification (Windows, macOS, Linux — Node.js 20+)

```bash
git clone https://github.com/huyvv533/qnx-pulseforge.git
cd qnx-pulseforge
npm install

# 1. Run the 8/8 TDD invariant test suite
npm test

# 2. Verify the clean QNX SDP 8.0 ADAS target (exits 0 + emits OASIS SARIF 2.1.0)
node cli/pulseforge.mjs audit targets/qnx8-adas-safety --sarif build/pulseforge.sarif.json

# 3. Run against the intentional deadlock & capability hazard reproducer (catches CRITICAL/HIGH defects)
node cli/pulseforge.mjs audit targets/qnx8-adas-safety/repros

# 4. Launch the interactive Web Studio & Codelab locally
npm run dev
```

### B. Cross-Compiling & Booting Target Binaries on QNX SDP 8.0 (`qcc` + `mkifs` + `QEMU x86_64`)

With **QNX SDP 8.0** (*QNX Everywhere*) installed on your host:

```bash
# 1. Load QNX SDP 8.0 environment variables (QNX_HOST, QNX_TARGET)
source ~/qnx800/qnxsdp-env.sh

# 2. Cross-compile all 3 QNX 8.0 binaries, compile secpol.bin, and assemble the bootable IFS image
cd targets/qnx8-adas-safety
make QNX_ARCH=x86_64 all          # Or: make QNX_ARCH=aarch64le all

# 3. Boot the verified QNX 8.0 IFS image inside QEMU x86_64
make QNX_ARCH=x86_64 qemu-x86_64
```
