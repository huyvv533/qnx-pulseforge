import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  auditQnxWorkspace,
  synthesizeLeastPrivilegeSecpol,
  remediateDeadlockAndCapabilities,
  toSarifReport,
  PRESET_SCENARIOS,
} from "../engine/pulseforgeCore.mjs";

describe("QNX PulseForge 8.0 Microkernel Verification Engine", () => {
  it("1. detects 3-node synchronous MsgSend Send-Blocked deadlock cycles (QNX-IPC-001)", () => {
    const buggy = PRESET_SCENARIOS.find((p) => p.id === "adas-deadlock")!;
    expect(buggy).toBeDefined();

    const report = auditQnxWorkspace(buggy.files);
    expect(report.cycles.length).toBeGreaterThanOrEqual(1);
    expect(report.cycles[0]).toContain("lidar_resmgr");
    expect(report.cycles[0]).toContain("fusion_service");
    expect(report.cycles[0]).toContain("brake_actuator");
    expect(report.findings.some((f) => f.ruleId === "QNX-IPC-001" && f.severity === "CRITICAL")).toBe(true);
  });

  it("2. proves non-blocking MsgSendPulse breaks synchronous cycles cleanly with 0 false positives", () => {
    const clean = PRESET_SCENARIOS.find((p) => p.id === "adas-verified-qnx8")!;
    expect(clean).toBeDefined();

    const report = auditQnxWorkspace(clean.files);
    expect(report.cycles).toHaveLength(0);
    expect(report.edges.some((e) => e.kind === "MsgSendPulse")).toBe(true);
    expect(report.findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH")).toHaveLength(0);
  });

  it("3. flags _NTO_CHF_FIXED_PRIORITY priority-inheritance disablement (QNX-IPC-002) and unbounded PROCMGR_AID_MEM_PHYS (QNX-SECPOL-001)", () => {
    const surgical = PRESET_SCENARIOS.find((p) => p.id === "surgical-arm-hazard")!;
    const report = auditQnxWorkspace(surgical.files);

    expect(report.findings.some((f) => f.ruleId === "QNX-IPC-002")).toBe(true);
    expect(report.findings.some((f) => f.ruleId === "QNX-SECPOL-001")).toBe(true);
  });

  it("4. detects mkifs .build startup race conditions (missing waitfor) and missing secpolpush -l lock (QNX-IFS-001 / QNX-IFS-002)", () => {
    const report = auditQnxWorkspace([
      {
        path: "src/server.c",
        content: `
          int main(void) {
            int chid = ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK);
            name_attach(NULL, "motor_ctrl", 0);
            procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE, PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
            setreuid(105, 105);
          }`,
      },
      {
        path: "src/client.c",
        content: `
          int main(void) {
            int coid = name_open("motor_ctrl", 0);
            MsgSend(coid, "go", 2, NULL, 0);
            procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
            setreuid(106, 106);
          }`,
      },
      {
        path: "system.build",
        content: `
          [+script] .script = {
            on -T client_t /proc/boot/client &
            on -T server_t /proc/boot/server &
          }`,
      },
    ]);

    expect(report.findings.some((f) => f.ruleId === "QNX-IFS-001")).toBe(true);
    expect(report.findings.some((f) => f.ruleId === "QNX-IFS-002")).toBe(true);
  });

  it("5. auto-synthesizes valid QNX 8.0 secpol.txt with types, allow_attach, allow_link, bounded abilities, and __secpol_Locked", () => {
    const clean = PRESET_SCENARIOS.find((p) => p.id === "adas-verified-qnx8")!;
    const report = auditQnxWorkspace(clean.files);
    const secpol = synthesizeLeastPrivilegeSecpol(report);

    expect(secpol).toContain("type lidar_t;");
    expect(secpol).toContain("allow_attach lidar_t /dev/adas/lidar0;");
    expect(secpol).toContain("allow_link lidar_t fusion_t;");
    expect(secpol).toContain("__secpol_Locked;");
  });

  it("6. auto-remediates cyclic MsgSend, _NTO_CHF_FIXED_PRIORITY, and unbounded MEM_PHYS so re-audit yields 0 critical/high defects", () => {
    const buggy = PRESET_SCENARIOS.find((p) => p.id === "adas-deadlock")!;
    const fixedFiles = remediateDeadlockAndCapabilities(buggy.files);
    const afterReport = auditQnxWorkspace(fixedFiles);

    expect(afterReport.cycles).toHaveLength(0);
    expect(afterReport.findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH")).toHaveLength(0);
  });

  it("7. exports valid OASIS SARIF 2.1.0 report for CI/CD safety gates", () => {
    const buggy = PRESET_SCENARIOS.find((p) => p.id === "adas-deadlock")!;
    const report = auditQnxWorkspace(buggy.files);
    const sarif = toSarifReport(report);

    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("QNX PulseForge 8.0");
    expect(sarif.runs[0].results.length).toBe(report.findings.length);
  });

  it("8. verifies the real targets/qnx8-adas-safety QNX SDP 8.0 target directory passes with 0 findings while repros/buggy_cyclic_deadlock.c fails", () => {
    const targetDir = path.resolve(process.cwd(), "targets/qnx8-adas-safety");
    const header = fs.readFileSync(path.join(targetDir, "include/adas_ipc.h"), "utf8");
    const prodFiles = [
      { path: "include/adas_ipc.h", content: header },
      { path: "src/lidar_resmgr.c", content: fs.readFileSync(path.join(targetDir, "src/lidar_resmgr.c"), "utf8") },
      { path: "src/fusion_service.c", content: fs.readFileSync(path.join(targetDir, "src/fusion_service.c"), "utf8") },
      { path: "src/brake_actuator.c", content: fs.readFileSync(path.join(targetDir, "src/brake_actuator.c"), "utf8") },
      { path: "qnx8-adas-qemu.build", content: fs.readFileSync(path.join(targetDir, "qnx8-adas-qemu.build"), "utf8") },
      { path: "secpol.txt", content: fs.readFileSync(path.join(targetDir, "secpol.txt"), "utf8") },
    ];
    const prodAudit = auditQnxWorkspace(prodFiles);
    expect(prodAudit.cycles).toHaveLength(0);
    expect(prodAudit.findings).toHaveLength(0);

    const reproAudit = auditQnxWorkspace([
      {
        path: "repros/buggy_cyclic_deadlock.c",
        content: fs.readFileSync(path.join(targetDir, "repros/buggy_cyclic_deadlock.c"), "utf8"),
      },
    ]);
    expect(reproAudit.cycles.length).toBeGreaterThanOrEqual(1);
    expect(reproAudit.findings.some((f) => f.ruleId === "QNX-IPC-001")).toBe(true);
    expect(reproAudit.findings.some((f) => f.ruleId === "QNX-IPC-002")).toBe(true);
    expect(reproAudit.findings.some((f) => f.ruleId === "QNX-SECPOL-001")).toBe(true);
  });
});
