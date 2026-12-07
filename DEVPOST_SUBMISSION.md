# QNX Global Hackathon — Complete Ready-to-Paste Devpost Submission (`QNX PulseForge 8.0`)

- **Hackathon Page:** https://qnx.devpost.com/
- **Deadline:** December 15, 2026 @ 2:00 PM EST
- **Project Name:** `QNX PulseForge 8.0`
- **Elevator Pitch (Tagline):** `Static Microkernel IPC Deadlock Verifier, Priority-Inheritance Auditor, secpol Security Compiler & mkifs Boot Inspector for QNX SDP 8.0.`
- **Selected Category:** `Developer Tooling & Host Tools`
- **Bonus Prizes Entered:**
  1. `Best Codelab / Tutorial` ($3,500 USD) — **Codelab URL:** `https://huyvv533.github.io/qnx-pulseforge/codelab.html`
  2. `Best Use of QNX-specific Technologies` ($3,500 USD)
- **Public GitHub Repository (`MIT` License in About section):** `https://github.com/huyvv533/qnx-pulseforge`
- **Live Host Web Studio Demo:** `https://huyvv533.github.io/qnx-pulseforge/`
- **Built With:** `qnx-8.0`, `c`, `qcc`, `mkifs`, `qemu`, `typescript`, `react`, `nodejs`, `sarif`

---

## Project Description (Copy-Paste into Devpost Story)

### Inspiration
In **QNX OS 8.0**, device drivers, sensor pipelines, and file systems execute as memory-isolated user-space processes outside the `procnto-smp-instr` microkernel, coordinating via synchronous **Native Message Passing** (`MsgSend` / `MsgReceive` / `MsgReply`), non-blocking 40-byte **Pulses** (`MsgSendPulse`), **Resource Managers** (`resmgr_attach`), **Mandatory Security Policies** (`secpol` / `secpolcompile`), and **IFS Boot Images** (`mkifs` `.build`).

While `qcc` compiles each C binary cleanly in isolation, three cross-process hazards routinely escape compile-time checks in safety-critical automotive (`ISO 26262`) and medical robotics (`IEC 62304`) systems:
1. **Synchronous `MsgSend()` Send-Hierarchy Cycles:** Because `MsgSend()` blocks the caller in `STATE_SEND` / `STATE_REPLY` until `MsgReply()`, any cyclic `MsgSend()` ring (`lidar_resmgr -> fusion_service -> brake_actuator -> lidar_resmgr`) causes a deterministic multi-process deadlock.
2. **Disabled Microkernel Priority Inheritance & Unbounded MMIO Abilities:** Passing `_NTO_CHF_FIXED_PRIORITY` to `ChannelCreate()` disables QNX message-driven priority inheritance for `SCHED_FIFO` threads, while `procmgr_ability(..., PROCMGR_AID_MEM_PHYS, ...)` without `PROCMGR_AOP_SUBRANGE` grants arbitrary physical RAM access after dropping root.
3. **`mkifs` `.build` Startup Races & Unlocked `secpol`:** Spawning clients in `[+script]` before a server's `waitfor /dev/...` barrier causes intermittent boot races, and omitting `secpolpush -l` leaves kernel security policy mutable at runtime.

### What It Does
**QNX PulseForge 8.0** is a zero-dependency host static verification CLI (`node cli/pulseforge.mjs`), interactive **Microkernel Topology & Auto-Remediation Web Studio**, and **6-Step Interactive QNX 8.0 Engineering Codelab**:
- **Cross-Process Native IPC Cycle & Priority-Inheritance Solver (`QNX-IPC-001..003`):** Parses QNX 8.0 C source and headers (`resmgr_attach`, `name_attach`, `name_open`, `open("/dev/...")`, `ChannelCreate`, `SchedSet`, `MsgSend*`, `MsgSendPulse*`), constructs the system-wide IPC graph, detects synchronous `MsgSend()` cycles while proving non-blocking `MsgSendPulse(..., SIGEV_PULSE_PRIO_INHERIT, ...)` breaks Send-Wait cycles, and flags `_NTO_CHF_FIXED_PRIORITY` priority-inversion hazards.
- **Least-Privilege `secpol.txt` Compiler & `procmgr_ability()` Auditor (`QNX-SECPOL-001..003`):** Verifies subrange-bounded `PROCMGR_AOP_SUBRANGE | PROCMGR_AID_MEM_PHYS`, `PROCMGR_AOP_LOCK`, non-root UID transitions, and auto-synthesizes `secpolcompile`-ready `secpol.txt` policies ending in `__secpol_Locked;`.
- **`mkifs` `.build` Boot Race & Policy Lock Auditor (`QNX-IFS-001..002`):** Verifies topological `waitfor` barriers and `secpolpush` / `secpolpush -l` transitions in QNX 8.0 `.build` scripts, outputting **OASIS SARIF 2.1.0** for CI/CD gates.
- **Complete QNX SDP 8.0 Target Pipeline (`targets/qnx8-adas-safety/`):** Ships genuine QNX 8.0 C11 ADAS services (`lidar_resmgr.c`, `fusion_service.c`, `brake_actuator.c`), a cross-architecture `Makefile` (`qcc -Vgcc_ntox86_64` for QEMU and `-Vgcc_ntoaarch64le` for ARM64 / Raspberry Pi 5), `qnx8-adas-qemu.build`, `secpol.txt`, and counterexample reproducer `repros/buggy_cyclic_deadlock.c`.

### Evidence of QNX 8.0 Use (Files, APIs & Toolchain)
- **QNX Version & Target:** QNX SDP 8.0 (*QNX Everywhere*), targeting **QEMU `x86_64`** (`gcc_ntox86_64`) and **ARM64** (`gcc_ntoaarch64le`), plus cross-platform host verification (`Windows`, `macOS`, `Linux`).
- **QNX 8.0 Source & Config Artifacts:**
  - `targets/qnx8-adas-safety/src/lidar_resmgr.c` — `ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK)`, `dispatch_create_channel`, `iofunc_func_init`, `resmgr_attach("/dev/adas/lidar0")`, `procmgr_ability(PROCMGR_AOP_SUBRANGE | PROCMGR_AID_MEM_PHYS)`.
  - `targets/qnx8-adas-safety/src/fusion_service.c` & `src/brake_actuator.c` — `SchedSet(SCHED_FIFO)`, `name_attach`, `name_open`, `MsgReceive`, `MsgSend`, `MsgReply`, `MsgSendPulse(..., SIGEV_PULSE_PRIO_INHERIT, ...)`.
  - `targets/qnx8-adas-safety/qnx8-adas-qemu.build` & `secpol.txt` & `Makefile` — `procnto-smp-instr`, `secpolcompile`, `mkifs`, `secpolpush -l`, `waitfor`, `on -T <domain>_t`.
  - `src/engine/pulseforgeCore.mjs` & `cli/pulseforge.mjs` — Host static analyzer & SARIF `2.1.0` generator verified by `8/8` Vitest TDD tests (`src/__tests__/pulseforge.test.ts`).
  - `public/codelab.html` — Step-by-step interactive QNX 8.0 Codelab (`https://huyvv533.github.io/qnx-pulseforge/codelab.html`).
