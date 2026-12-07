import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire("D:/tu-kiem-tien/bounty_work/js_tools/package.json");
const { chromium } = require("playwright-core");
const CHROME_EXE = "C:/Users/ADMIN/AppData/Local/ms-playwright/chromium-1208/chrome-win64/chrome.exe";
const BUN = "D:/tu-kiem-tien/bounty_work/js_tools/node_modules/bun/bin/bun.exe";

const PROJ = "D:/tu-kiem-tien/qnx_hackathon";
const SHOTS = path.join(PROJ, "screenshots");
const VIDEO_TMP = path.join(PROJ, "screenshots", "_video_tmp");
const YT_READY = "D:/tu-kiem-tien/youtube_uploads_ready";
fs.mkdirSync(SHOTS, { recursive: true });
fs.mkdirSync(VIDEO_TMP, { recursive: true });
fs.mkdirSync(YT_READY, { recursive: true });

const server = spawn(BUN, ["x", "vite", "preview", "--port", "8096", "--host", "127.0.0.1"], {
  cwd: PROJ,
  stdio: ["ignore", "pipe", "pipe"],
});

await new Promise((r) => setTimeout(r, 2500));

const browser = await chromium.launch({ headless: true, executablePath: CHROME_EXE });

// 1. Capture 5 crisp 1280x800 screenshots + verify 0 console/page errors across Studio & Codelab
const shotCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
const shotPage = await shotCtx.newPage();
const errors = [];
shotPage.on("pageerror", (e) => errors.push(String(e)));
shotPage.on("console", (m) => {
  if (m.type() === "error") errors.push(m.text());
});

await shotPage.goto("http://127.0.0.1:8096/", { waitUntil: "networkidle" });
await shotPage.waitForTimeout(500);
await shotPage.screenshot({ path: path.join(SHOTS, "01-adas-deadlock-detected.png") });

await shotPage.click("#btn-auto-remediate");
await shotPage.waitForTimeout(500);
await shotPage.screenshot({ path: path.join(SHOTS, "02-auto-remediated-pulse-verified.png") });

await shotPage.click("#tab-workbench");
await shotPage.waitForTimeout(400);
await shotPage.screenshot({ path: path.join(SHOTS, "03-qnx8-c-and-buildfile-workbench.png") });

await shotPage.click("#tab-secpol");
await shotPage.waitForTimeout(400);
await shotPage.screenshot({ path: path.join(SHOTS, "04-synthesized-secpol-compiler.png") });

await shotPage.goto("http://127.0.0.1:8096/codelab.html", { waitUntil: "networkidle" });
await shotPage.waitForTimeout(400);
await shotPage.screenshot({ path: path.join(SHOTS, "05-qnx8-interactive-codelab.png") });
await shotCtx.close();

if (errors.length > 0) {
  console.error("Console/Page errors:", errors);
  server.kill();
  await browser.close();
  process.exit(1);
}
console.log("QNX PulseForge 8.0: 0 console/page errors verified across Studio & Codelab!");

// 2. Record ~108-second (1m 48s — strictly under QNX Global Hackathon 3-minute limit!) HD 1280x720 video
const vidCtx = await browser.newContext({
  viewport: { width: 1280, height: 720 },
  recordVideo: { dir: VIDEO_TMP, size: { width: 1280, height: 720 } },
});
const page = await vidCtx.newPage();

async function showCaption(step, title, subtitle, ms) {
  await page.evaluate(
    ({ step, title, subtitle }) => {
      let banner = document.getElementById("demo-caption-banner");
      if (!banner) {
        banner = document.createElement("div");
        banner.id = "demo-caption-banner";
        Object.assign(banner.style, {
          position: "fixed",
          bottom: "18px",
          left: "50%",
          transform: "translateX(-50%)",
          zIndex: "99999",
          background: "rgba(15, 23, 42, 0.94)",
          color: "#f8fafc",
          padding: "12px 22px",
          borderRadius: "14px",
          border: "2px solid #0ea5e9",
          boxShadow: "0 16px 36px rgba(15, 23, 42, 0.38)",
          fontFamily: "Segoe UI, system-ui, sans-serif",
          maxWidth: "960px",
          width: "max-content",
          textAlign: "center",
          pointerEvents: "none",
        });
        document.body.appendChild(banner);
      }
      banner.innerHTML = `<div style="font-size:11px;font-weight:800;letter-spacing:0.1em;color:#fbbf24;text-transform:uppercase">${step}</div>
        <div style="font-size:16.5px;font-weight:800;margin:2px 0">${title}</div>
        <div style="font-size:12.8px;color:#cbd5e1">${subtitle}</div>`;
    },
    { step, title, subtitle }
  );
  await page.waitForTimeout(ms);
}

await page.goto("http://127.0.0.1:8096/", { waitUntil: "networkidle" });
await showCaption(
  "QNX Global Hackathon • Developer Tooling & Host Tools",
  "QNX PulseForge 8.0 — Microkernel IPC Deadlock, secpol & mkifs Verifier",
  "Catches cross-process MsgSend() Send-Blocked rings, disabled priority inheritance, and secpol gaps before QEMU/target boot.",
  13000
);

await showCaption(
  "Hazard 1 / 4 • Synchronous MsgSend() Cycle & _NTO_CHF_FIXED_PRIORITY",
  "3-Process ADAS Ring Deadlocks in STATE_SEND / STATE_REPLY",
  "lidar_resmgr (prio 55) -> fusion_service (prio 58) -> brake_actuator (prio 63) -> lidar_resmgr + unbounded MEM_PHYS.",
  14000
);

await page.click("#btn-auto-remediate");
await showCaption(
  "Deterministic Auto-Remediation • Native QNX 8.0 Pulses",
  "Converted Closing MsgSend() to Non-Blocking MsgSendPulse(SIGEV_PULSE_PRIO_INHERIT)",
  "Breaks synchronous Send-Wait cycle, restores microkernel priority inheritance, and bounds MEM_PHYS to 4 KiB BAR.",
  15000
);

await page.click("#tab-workbench");
await showCaption(
  "QNX SDP 8.0 Target Artifacts • C11 + mkifs .build + secpol.txt",
  "Live AST Re-Verification Across Resource Managers & Boot Scripts",
  "Inspect lidar_resmgr.c, brake_actuator.c (MsgSendPulse), and qnx8-adas-qemu.build (procnto-smp-instr & waitfor barriers).",
  12000
);
await page.click(".file-list-btn:nth-of-type(3)");
await page.waitForTimeout(4000);
await page.click(".file-list-btn:nth-of-type(4)");
await page.waitForTimeout(4000);

await page.click("#preset-surgical-arm-hazard");
await page.click("#tab-topology");
await showCaption(
  "Medical Robotics IEC 62304 Scenario • mkifs Boot Race",
  "Detects Client Spawned Before Resource Manager waitfor Barrier (QNX-IFS-001)",
  "Also flags missing secpolpush -l policy lock (QNX-IFS-002) and _NTO_CHF_FIXED_PRIORITY on torque_resmgr.",
  12000
);

await page.click("#preset-adas-verified-qnx8");
await page.click("#tab-secpol");
await showCaption(
  "Least-Privilege Mandatory Access Control • secpolcompile",
  "Auto-Synthesizes QNX 8.0 secpol.txt Ending in __secpol_Locked",
  "Generates type domains, allow_attach pathspace rules, allow_link IPC edges, and subrange-bounded abilities.",
  10000
);

await page.click("#tab-sarif");
await showCaption(
  "CI/CD Safety Gate • OASIS SARIF 2.1.0 & Zero-Dependency Host CLI",
  "Run `node cli/pulseforge.mjs audit targets/qnx8-adas-safety` Alongside qcc & mkifs",
  "Cross-compiles with qcc -Vgcc_ntox86_64 / -Vgcc_ntoaarch64le and boots verified IFS images in QEMU.",
  10000
);

await page.goto("http://127.0.0.1:8096/codelab.html", { waitUntil: "networkidle" });
await showCaption(
  "Bonus Track • Interactive 6-Step QNX SDP 8.0 Engineering Codelab",
  "Hands-On Tutorial: QNX Everywhere Setup -> MsgSendPulse -> secpol -> QEMU Boot",
  "Teaches developers step-by-step how to eliminate microkernel deadlocks and lock QNX 8.0 security policies.",
  9000
);
await page.click(".step-btn:nth-of-type(2)");
await page.waitForTimeout(3500);
await page.click(".step-btn:nth-of-type(5)");
await page.waitForTimeout(3500);
await page.click(".step-btn:nth-of-type(6)");
await page.click(".quiz-opt:nth-of-type(2)");
await showCaption(
  "QNX PulseForge 8.0 • Open Source (MIT)",
  "Ship Deadlock-Free, Least-Privilege Real-Time Systems on QNX 8.0",
  "Live Studio, Codelab & QNX 8.0 Target Repo: github.com/huyvv533/qnx-pulseforge",
  8000
);

const videoObj = page.video();
await vidCtx.close();
const recordedPath = await videoObj.path();
const destProj = path.join(PROJ, "qnx-pulseforge-demo.webm");
const destYt = path.join(YT_READY, "05_qnx_pulseforge_global_hackathon_demo.webm");
fs.copyFileSync(recordedPath, destProj);
fs.copyFileSync(recordedPath, destYt);

console.log("Saved HD demo video ->", destProj, "size=", fs.statSync(destProj).size);
console.log("Copied YouTube-ready video ->", destYt);

server.kill();
await browser.close();
process.exit(0);
