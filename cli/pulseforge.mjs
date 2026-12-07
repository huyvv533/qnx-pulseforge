#!/usr/bin/env node
/**
 * QNX PulseForge 8.0 Host CLI (`pulseforge`)
 * Usage:
 *   node cli/pulseforge.mjs audit <target_dir> [--sarif <out.sarif.json>] [--emit-secpol <out.secpol.txt>]
 */
import fs from "node:fs";
import path from "node:path";
import {
  auditQnxWorkspace,
  synthesizeLeastPrivilegeSecpol,
  toSarifReport,
} from "../src/engine/pulseforgeCore.mjs";

function collectTargetFiles(rootDir, includeRepros = false) {
  const results = [];
  function walk(curr) {
    for (const entry of fs.readdirSync(curr, { withFileTypes: true })) {
      if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "build") continue;
      if (!includeRepros && entry.name === "repros") continue;
      const full = path.join(curr, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (/\.(c|cc|cpp|h|hpp|build|txt|secpol)$/i.test(entry.name)) {
        const rel = path.relative(rootDir, full).replace(/\\/g, "/");
        results.push({ path: rel, content: fs.readFileSync(full, "utf8") });
      }
    }
  }
  walk(rootDir);
  return results;
}

const args = process.argv.slice(2);
const cmd = args[0] || "audit";
const targetArg = args[1] || "targets/qnx8-adas-safety";
const targetDir = path.resolve(process.cwd(), targetArg);

if (cmd === "--help" || cmd === "-h") {
  console.log("QNX PulseForge 8.0 — Host Static Verifier for QNX SDP 8.0");
  console.log("Usage: node cli/pulseforge.mjs audit <dir> [--sarif <file>] [--emit-secpol <file>]");
  process.exit(0);
}

if (!fs.existsSync(targetDir)) {
  console.error(`Target directory not found: ${targetDir}`);
  process.exit(2);
}

const includeRepros = path.basename(targetDir).toLowerCase() === "repros";
const files = collectTargetFiles(targetDir, includeRepros);
const report = auditQnxWorkspace(files);

console.log(`=== QNX PulseForge 8.0 Verification Report ===`);
console.log(`Target: ${targetDir} (${files.length} QNX artifacts scanned)`);
console.log(
  `Services: ${report.nodes.length} | IPC Edges: ${report.edges.length} | Sync Cycles: ${report.cycles.length}`
);
console.log(
  `Findings: CRITICAL=${report.counts.CRITICAL}, HIGH=${report.counts.HIGH}, MEDIUM=${report.counts.MEDIUM}`
);

for (const f of report.findings) {
  console.log(`  [${f.severity}] ${f.ruleId} (${f.file}:${f.line}) — ${f.message}`);
}

const sarifIdx = args.indexOf("--sarif");
if (sarifIdx !== -1 && args[sarifIdx + 1]) {
  const sarifOut = path.resolve(process.cwd(), args[sarifIdx + 1]);
  fs.mkdirSync(path.dirname(sarifOut), { recursive: true });
  fs.writeFileSync(sarifOut, JSON.stringify(toSarifReport(report), null, 2));
  console.log(`SARIF 2.1.0 written -> ${sarifOut}`);
}

const secpolIdx = args.indexOf("--emit-secpol");
if (secpolIdx !== -1 && args[secpolIdx + 1]) {
  const secOut = path.resolve(process.cwd(), args[secpolIdx + 1]);
  fs.mkdirSync(path.dirname(secOut), { recursive: true });
  fs.writeFileSync(secOut, synthesizeLeastPrivilegeSecpol(report));
  console.log(`Synthesized QNX 8.0 secpol written -> ${secOut}`);
}

process.exit(report.counts.CRITICAL > 0 || report.counts.HIGH > 0 ? 1 : 0);
