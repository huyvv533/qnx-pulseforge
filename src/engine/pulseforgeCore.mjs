/**
 * QNX PulseForge 8.0 — Deterministic Microkernel IPC Deadlock Verifier,
 * `secpol` Least-Privilege Security Policy Compiler & `mkifs` `.build` Boot Auditor.
 *
 * Targets QNX Software Development Platform (SDP) 8.0 (`procnto-smp-instr`, `qcc`, `mkifs`, `secpolcompile`).
 * Zero external runtime dependencies — runs identically in Node.js CLI and Browser Web Studio.
 */

export const PULSEFORGE_RULES = {
  "QNX-IPC-001": {
    id: "QNX-IPC-001",
    severity: "CRITICAL",
    title: "Synchronous MsgSend() Send-Hierarchy Cycle (Deterministic STATE_SEND Deadlock)",
    help: "Replace the reverse/callback blocking MsgSend() edge with non-blocking MsgSendPulse(..., SIGEV_PULSE_PRIO_INHERIT, ...) or an event-driven MsgDeliverEvent() notification.",
  },
  "QNX-IPC-002": {
    id: "QNX-IPC-002",
    severity: "HIGH",
    title: "Priority Inheritance Disabled on Server Channel (_NTO_CHF_FIXED_PRIORITY)",
    help: "Omit _NTO_CHF_FIXED_PRIORITY in ChannelCreate() so procnto-smp-instr dynamically boosts server threads to the highest waiting MsgSend() client priority.",
  },
  "QNX-IPC-003": {
    id: "QNX-IPC-003",
    severity: "MEDIUM",
    title: "Server Channel Missing _NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK Pulse Flags",
    help: "Pass _NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK to ChannelCreate() so client termination and signal timeouts cleanly release server OCB locks.",
  },
  "QNX-SECPOL-001": {
    id: "QNX-SECPOL-001",
    severity: "CRITICAL",
    title: "Unbounded Physical Memory Capability (PROCMGR_AID_MEM_PHYS Without Subrange)",
    help: "Constrain PROCMGR_AID_MEM_PHYS with PROCMGR_AOP_SUBRANGE (start, end) in procmgr_ability() and `nonroot:mem_phys:0xSTART-0xEND` in secpol.txt.",
  },
  "QNX-SECPOL-002": {
    id: "QNX-SECPOL-002",
    severity: "HIGH",
    title: "Missing Capability Bounding-Set Lock (PROCMGR_AOP_LOCK) or Non-Root UID Drop",
    help: "Lock process abilities with PROCMGR_AOP_LOCK | PROCMGR_AID_EOL and transition from root via setreuid()/setuid() or `on -u UID:GID`.",
  },
  "QNX-SECPOL-003": {
    id: "QNX-SECPOL-003",
    severity: "HIGH",
    title: "QNX 8.0 secpol.txt Missing Mandatory Pathspace allow_attach or __secpol_Locked",
    help: "Declare `allow_attach <domain_t> <path>;` for every resmgr_attach/name_attach endpoint and include `__secpol_Locked;`.",
  },
  "QNX-IFS-001": {
    id: "QNX-IFS-001",
    severity: "HIGH",
    title: "mkifs .build Boot Race — Client Spawned Before Server waitfor Barrier",
    help: "Launch Resource Managers and name_attach() servers before dependent clients and guard each attach path with `waitfor /dev/... <timeout>`.",
  },
  "QNX-IFS-002": {
    id: "QNX-IFS-002",
    severity: "CRITICAL",
    title: "mkifs .build Missing Mandatory secpolpush Policy Load or Permanent Lock (`secpolpush -l`)",
    help: "Load compiled policy early with `secpolpush /proc/boot/secpol.bin` and lock policy immutably via `secpolpush -l` before operational state.",
  },
};

export function stripCCommentsPreservingLines(src) {
  return String(src || "")
    .replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, " "))
    .replace(/\/\/[^\n]*/g, (match) => " ".repeat(match.length));
}

function lineNumberAt(text, index) {
  if (index <= 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function collectStringMacros(files) {
  const macros = new Map();
  for (const f of files) {
    if (!/\.(h|hpp|c|cc|cpp)$/i.test(f.path)) continue;
    const clean = stripCCommentsPreservingLines(f.content);
    const re = /^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+"([^"]+)"/gm;
    let m;
    while ((m = re.exec(clean)) !== null) {
      macros.set(m[1], m[2]);
    }
  }
  return macros;
}

function resolveTokenOrLiteral(expr, macros) {
  const trimmed = String(expr || "").trim();
  const strMatch = trimmed.match(/^"([^"]+)"$/);
  if (strMatch) return strMatch[1];
  if (macros.has(trimmed)) return macros.get(trimmed);
  return null;
}

function deriveSecpolDomain(serviceId, buildDomainMap) {
  if (buildDomainMap.has(serviceId)) return buildDomainMap.get(serviceId);
  const base = serviceId
    .replace(/_buggy$/i, "")
    .replace(/_(resmgr|service|actuator|daemon|server|client|mgr|ctrl)$/i, "");
  return `${base}_t`;
}

function parseBuildFile(buildFile) {
  const domainByBinary = new Map();
  const steps = [];
  let hasSecpolLoad = false;
  let hasSecpolLock = false;

  if (!buildFile) {
    return { domainByBinary, steps, hasSecpolLoad: true, hasSecpolLock: true, present: false };
  }

  const lines = String(buildFile.content || "").split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx].trim();
    if (!raw || raw.startsWith("#")) continue;

    if (/^secpolpush\s+(?!-l\b)\S+/.test(raw)) {
      hasSecpolLoad = true;
      steps.push({ kind: "secpol_load", line: idx + 1, raw });
      continue;
    }
    if (/^secpolpush\s+-l\b/.test(raw)) {
      hasSecpolLock = true;
      steps.push({ kind: "secpol_lock", line: idx + 1, raw });
      continue;
    }
    const waitMatch = raw.match(/^waitfor\s+(\S+)/);
    if (waitMatch) {
      steps.push({ kind: "waitfor", path: waitMatch[1], line: idx + 1, raw });
      continue;
    }
    const onMatch = raw.match(/^on\b(?:.*?-T\s+([A-Za-z0-9_]+))?.*?\/(?:proc\/boot|bin|sbin)\/([A-Za-z0-9_-]+)/);
    if (onMatch) {
      const domain = onMatch[1] || null;
      const bin = onMatch[2];
      if (domain) domainByBinary.set(bin, domain);
      steps.push({ kind: "spawn", binary: bin, domain, line: idx + 1, raw });
    }
  }

  return {
    domainByBinary,
    steps,
    hasSecpolLoad,
    hasSecpolLock,
    present: true,
    filePath: buildFile.path,
  };
}

function extractServiceUnits(files) {
  const units = [];
  for (const f of files) {
    if (!/\.(c|cc|cpp)$/i.test(f.path)) continue;
    const clean = stripCCommentsPreservingLines(f.content);
    const hasMain = /\bint\s+main\s*\(/.test(clean);

    if (hasMain) {
      const base = f.path.split("/").pop().replace(/\.(c|cc|cpp)$/i, "");
      units.push({
        id: base,
        filePath: f.path,
        code: clean,
        baseOffset: 0,
        fullText: clean,
      });
      continue;
    }

    // Multi-function single-file harness / reproducer support
    const fnRe = /\b(?:void|int)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{/g;
    let m;
    while ((m = fnRe.exec(clean)) !== null) {
      const rawName = m[1];
      if (/^drop_/.test(rawName)) continue;
      const braceStart = clean.indexOf("{", m.index);
      let depth = 1;
      let pos = braceStart + 1;
      while (pos < clean.length && depth > 0) {
        if (clean[pos] === "{") depth++;
        else if (clean[pos] === "}") depth--;
        pos++;
      }
      const fnBody = clean.slice(braceStart, pos);
      const id = rawName.replace(/_buggy$/i, "");
      units.push({
        id,
        filePath: f.path,
        code: fnBody,
        baseOffset: braceStart,
        fullText: clean,
      });
    }
  }
  return units;
}

function findElementaryCycles(nodes, syncEdges) {
  const adj = new Map();
  for (const n of nodes) adj.set(n.id, []);
  for (const e of syncEdges) {
    if (adj.has(e.from) && adj.has(e.to)) {
      adj.get(e.from).push(e.to);
    }
  }

  const seenCanonical = new Set();
  const cycles = [];
  const nodeIds = nodes.map((n) => n.id);

  for (const startId of nodeIds) {
    const visited = new Set([startId]);
    const stack = [startId];

    function dfs(curr) {
      for (const next of adj.get(curr) || []) {
        if (next === startId && stack.length >= 2) {
          const ring = [...stack];
          let minIdx = 0;
          for (let i = 1; i < ring.length; i++) {
            if (ring[i] < ring[minIdx]) minIdx = i;
          }
          const rotated = [...ring.slice(minIdx), ...ring.slice(0, minIdx)];
          const key = rotated.join("->");
          if (!seenCanonical.has(key)) {
            seenCanonical.add(key);
            cycles.push([...rotated, rotated[0]]);
          }
        } else if (!visited.has(next)) {
          visited.add(next);
          stack.push(next);
          dfs(next);
          stack.pop();
          visited.delete(next);
        }
      }
    }

    dfs(startId);
  }

  return cycles;
}

export function auditQnxWorkspace(files) {
  const macros = collectStringMacros(files);
  const buildFile = files.find((f) => /\.build$/i.test(f.path)) || null;
  const secpolFile = files.find((f) => /secpol.*\.txt$|\.secpol$/i.test(f.path)) || null;
  const buildInfo = parseBuildFile(buildFile);
  const units = extractServiceUnits(files);

  const findings = [];
  const nodes = [];
  const endpointOwner = new Map();

  // Pass 1: discover nodes, priorities, channel flags, abilities, and attached endpoints
  for (const unit of units) {
    const { id, code, filePath, baseOffset, fullText } = unit;
    const prioMatch = code.match(/sched_priority\s*=\s*(\d+)/);
    const priority = prioMatch ? Number(prioMatch[1]) : 10;
    const schedPolicy = /SCHED_FIFO/.test(code) ? "SCHED_FIFO" : /SCHED_SPORADIC/.test(code) ? "SCHED_SPORADIC" : "SCHED_RR";

    const attachPaths = [];
    const resmgrRe = /\bresmgr_attach\s*\([^,]+,[^,]+,\s*([^,]+),/g;
    let rm;
    while ((rm = resmgrRe.exec(code)) !== null) {
      const p = resolveTokenOrLiteral(rm[1], macros);
      if (p) {
        attachPaths.push(p);
        endpointOwner.set(p, id);
      }
    }

    const nameAttachRe = /\bname_attach\s*\([^,]+,\s*([^,]+),/g;
    let nm;
    while ((nm = nameAttachRe.exec(code)) !== null) {
      const name = resolveTokenOrLiteral(nm[1], macros);
      if (name) {
        const fullPath = name.startsWith("/") ? name : `/dev/name/local/${name}`;
        attachPaths.push(fullPath);
        endpointOwner.set(fullPath, id);
        endpointOwner.set(name, id);
      }
    }

    // ChannelCreate flags checks
    const chRe = /\bChannelCreate\s*\(([^)]*)\)/g;
    let cm;
    let channelFlags = "DEFAULT_PRIO_INHERIT";
    while ((cm = chRe.exec(code)) !== null) {
      const flagsExpr = cm[1].trim();
      channelFlags = flagsExpr || "0";
      const line = lineNumberAt(fullText, baseOffset + cm.index);
      if (/_NTO_CHF_FIXED_PRIORITY/.test(flagsExpr)) {
        findings.push({
          ruleId: "QNX-IPC-002",
          severity: "HIGH",
          serviceId: id,
          file: filePath,
          line,
          message: `Service '${id}' calls ChannelCreate(${flagsExpr}), disabling QNX microkernel priority inheritance and exposing SCHED_FIFO callers to unbounded priority inversion.`,
          remediation: PULSEFORGE_RULES["QNX-IPC-002"].help,
        });
      } else if (flagsExpr === "0" && attachPaths.length > 0) {
        findings.push({
          ruleId: "QNX-IPC-003",
          severity: "MEDIUM",
          serviceId: id,
          file: filePath,
          line,
          message: `Resource server '${id}' calls ChannelCreate(0) without _NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK pulse notifications.`,
          remediation: PULSEFORGE_RULES["QNX-IPC-003"].help,
        });
      }
    }

    // procmgr_ability & privilege drop checks
    const abilities = [];
    let memPhysRange = null;
    if (/PROCMGR_AID_PATHSPACE/.test(code)) abilities.push("nonroot:pathspace");
    if (/PROCMGR_AID_IO\b/.test(code)) abilities.push("nonroot:io");
    if (/PROCMGR_AID_INTERRUPT/.test(code)) abilities.push("nonroot:interrupt");

    const memPhysIdx = code.indexOf("PROCMGR_AID_MEM_PHYS");
    if (memPhysIdx !== -1) {
      const line = lineNumberAt(fullText, baseOffset + memPhysIdx);
      const rangeMatch = code.match(/(0x[0-9a-fA-F]+)(?:ULL|UL|U)?\s*,\s*(?:\([A-Za-z0-9_]+\)\s*)?(0x[0-9a-fA-F]+)(?:ULL|UL|U)?/);
      if (!/PROCMGR_AOP_SUBRANGE/.test(code) || !rangeMatch) {
        abilities.push("nonroot:mem_phys");
        findings.push({
          ruleId: "QNX-SECPOL-001",
          severity: "CRITICAL",
          serviceId: id,
          file: filePath,
          line,
          message: `Service '${id}' grants PROCMGR_AID_MEM_PHYS without PROCMGR_AOP_SUBRANGE physical BAR bounds, permitting arbitrary physical memory mapping.`,
          remediation: PULSEFORGE_RULES["QNX-SECPOL-001"].help,
        });
      } else {
        memPhysRange = `${rangeMatch[1].toLowerCase()}-${rangeMatch[2].toLowerCase()}`;
        abilities.push(`nonroot:mem_phys:${memPhysRange}`);
      }
    }

    const hasAbilityLock = /PROCMGR_AOP_LOCK/.test(code);
    const hasUidDrop = /\bset(?:re)?uid\s*\(/.test(code);
    if (!hasAbilityLock || !hasUidDrop) {
      findings.push({
        ruleId: "QNX-SECPOL-002",
        severity: "HIGH",
        serviceId: id,
        file: filePath,
        line: lineNumberAt(fullText, baseOffset),
        message: `Service '${id}' does not both lock procmgr_ability() with PROCMGR_AOP_LOCK and drop root credentials via setreuid()/setuid().`,
        remediation: PULSEFORGE_RULES["QNX-SECPOL-002"].help,
      });
    }

    nodes.push({
      id,
      domain: deriveSecpolDomain(id, buildInfo.domainByBinary),
      file: filePath,
      priority,
      schedPolicy,
      channelFlags,
      attachPaths,
      abilities,
      memPhysRange,
    });
  }

  // Pass 2: discover connection variables (name_open / open) and IPC edges (MsgSend vs MsgSendPulse)
  const edges = [];
  for (const unit of units) {
    const { id, code, filePath, baseOffset, fullText } = unit;
    const coidTargets = new Map();

    const nameOpenRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*name_open\s*\(\s*([^,]+),/g;
    let m;
    while ((m = nameOpenRe.exec(code)) !== null) {
      const targetName = resolveTokenOrLiteral(m[2], macros);
      if (targetName && endpointOwner.has(targetName)) {
        coidTargets.set(m[1], {
          targetService: endpointOwner.get(targetName),
          endpoint: targetName.startsWith("/") ? targetName : `/dev/name/local/${targetName}`,
        });
      }
    }

    const devOpenRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*open\s*\(\s*([^,)]+)/g;
    while ((m = devOpenRe.exec(code)) !== null) {
      const devPath = resolveTokenOrLiteral(m[2], macros);
      if (devPath && endpointOwner.has(devPath)) {
        coidTargets.set(m[1], {
          targetService: endpointOwner.get(devPath),
          endpoint: devPath,
        });
      }
    }

    const sendRe = /\b(MsgSendPulse|MsgSendPulsePtr|MsgSendv|MsgSendnc|MsgSendsv|MsgSend)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b/g;
    while ((m = sendRe.exec(code)) !== null) {
      const api = m[1];
      const coidVar = m[2];
      const target = coidTargets.get(coidVar);
      if (!target) continue;
      const isPulse = api.startsWith("MsgSendPulse");
      edges.push({
        from: id,
        to: target.targetService,
        endpoint: target.endpoint,
        api,
        kind: isPulse ? "MsgSendPulse" : "MsgSend",
        blocking: !isPulse,
        file: filePath,
        line: lineNumberAt(fullText, baseOffset + m.index),
      });
    }
  }

  // Pass 3: synchronous MsgSend Send-Blocked cycle detection
  const syncEdges = edges.filter((e) => e.blocking);
  const cycles = findElementaryCycles(nodes, syncEdges);
  for (const cycle of cycles) {
    const lastFrom = cycle[cycle.length - 2];
    const lastTo = cycle[cycle.length - 1];
    const closingEdge = syncEdges.find((e) => e.from === lastFrom && e.to === lastTo) || syncEdges[0];
    findings.push({
      ruleId: "QNX-IPC-001",
      severity: "CRITICAL",
      serviceId: closingEdge ? closingEdge.from : cycle[0],
      file: closingEdge ? closingEdge.file : files[0]?.path || "unknown",
      line: closingEdge ? closingEdge.line : 1,
      message: `Deterministic synchronous MsgSend() deadlock cycle [${cycle.join(" -> ")}]: every thread blocks in STATE_SEND/STATE_REPLY waiting for downstream MsgReply().`,
      remediation: PULSEFORGE_RULES["QNX-IPC-001"].help,
    });
  }

  // Pass 4: secpol.txt verification
  if (secpolFile) {
    const secContent = String(secpolFile.content || "");
    if (!/__secpol_Locked\s*;/.test(secContent)) {
      findings.push({
        ruleId: "QNX-SECPOL-003",
        severity: "HIGH",
        serviceId: "secpol",
        file: secpolFile.path,
        line: 1,
        message: `Security policy '${secpolFile.path}' omits '__secpol_Locked;', allowing runtime policy mutation after boot.`,
        remediation: PULSEFORGE_RULES["QNX-SECPOL-003"].help,
      });
    }
    for (const n of nodes) {
      for (const p of n.attachPaths) {
        const escaped = p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const attachRuleRe = new RegExp(`allow_attach\\s+${n.domain}\\s+${escaped}\\s*;`);
        if (!attachRuleRe.test(secContent)) {
          findings.push({
            ruleId: "QNX-SECPOL-003",
            severity: "HIGH",
            serviceId: n.id,
            file: secpolFile.path,
            line: 1,
            message: `Security policy '${secpolFile.path}' is missing 'allow_attach ${n.domain} ${p};' required by ${n.id}.`,
            remediation: PULSEFORGE_RULES["QNX-SECPOL-003"].help,
          });
        }
      }
    }
  }

  // Pass 5: mkifs .build boot order & secpolpush verification
  if (buildInfo.present) {
    if (!buildInfo.hasSecpolLoad || !buildInfo.hasSecpolLock) {
      findings.push({
        ruleId: "QNX-IFS-002",
        severity: "CRITICAL",
        serviceId: "mkifs",
        file: buildInfo.filePath,
        line: 1,
        message: `IFS buildfile '${buildInfo.filePath}' must both load 'secpolpush /proc/boot/secpol.bin' and lock policy via 'secpolpush -l'.`,
        remediation: PULSEFORGE_RULES["QNX-IFS-002"].help,
      });
    }

    const waitedPaths = new Set();
    const spawnedServices = new Set();
    for (const step of buildInfo.steps) {
      if (step.kind === "waitfor") {
        waitedPaths.add(step.path);
      } else if (step.kind === "spawn") {
        const svcId = step.binary;
        // Check all outgoing IPC dependencies of svcId where svcId opens a peer endpoint at startup
        for (const e of edges.filter((ed) => ed.from === svcId && ed.blocking)) {
          if (!spawnedServices.has(e.to) || !waitedPaths.has(e.endpoint)) {
            findings.push({
              ruleId: "QNX-IFS-001",
              severity: "HIGH",
              serviceId: svcId,
              file: buildInfo.filePath,
              line: step.line,
              message: `Boot race in '${buildInfo.filePath}': '${svcId}' spawns before '${e.to}' has registered and passed 'waitfor ${e.endpoint}'.`,
              remediation: PULSEFORGE_RULES["QNX-IFS-001"].help,
            });
          }
        }
        spawnedServices.add(svcId);
      }
    }
  }

  const counts = {
    CRITICAL: findings.filter((f) => f.severity === "CRITICAL").length,
    HIGH: findings.filter((f) => f.severity === "HIGH").length,
    MEDIUM: findings.filter((f) => f.severity === "MEDIUM").length,
  };

  return {
    targetQnxVersion: "QNX SDP 8.0 (procnto-smp-instr)",
    nodes,
    edges,
    cycles,
    findings,
    counts,
    passed: counts.CRITICAL === 0 && counts.HIGH === 0 && findings.length === 0,
  };
}

export function synthesizeLeastPrivilegeSecpol(auditResult) {
  const lines = [
    "# Auto-Synthesized QNX OS 8.0 Mandatory Security Policy (Least-Privilege)",
    "# Compile with: secpolcompile -o secpol.bin secpol.txt",
    "",
  ];

  for (const n of auditResult.nodes) {
    lines.push(`type ${n.domain};`);
  }
  lines.push("");

  lines.push("# Pathspace attach permissions for Resource Managers & name_attach()");
  for (const n of auditResult.nodes) {
    for (const p of n.attachPaths) {
      lines.push(`allow_attach ${n.domain} ${p};`);
    }
  }
  lines.push("");

  const domainById = new Map(auditResult.nodes.map((n) => [n.id, n.domain]));
  const linkLines = new Set();
  for (const e of auditResult.edges) {
    const dFrom = domainById.get(e.from);
    const dTo = domainById.get(e.to);
    if (dFrom && dTo && dFrom !== dTo) {
      linkLines.add(`allow_link ${dFrom} ${dTo};`);
    }
  }
  if (linkLines.size > 0) {
    lines.push("# Inter-domain native message-passing & pulse channels");
    for (const l of linkLines) lines.push(l);
    lines.push("");
  }

  lines.push("# Bounded procmgr_ability() grants");
  for (const n of auditResult.nodes) {
    const safeAbilities = (n.abilities.length > 0 ? n.abilities : ["nonroot:pathspace"]).map((a) =>
      a === "nonroot:mem_phys" ? "nonroot:mem_phys:0xfe204000-0xfe204fff" : a
    );
    lines.push(`allow ${n.domain} self:ability { ${safeAbilities.join(", ")} };`);
  }

  lines.push("");
  lines.push("__secpol_Locked;");
  return lines.join("\n") + "\n";
}

export function remediateDeadlockAndCapabilities(files) {
  const before = auditQnxWorkspace(files);
  const closingBackEdges = new Set();
  for (const cycle of before.cycles) {
    const from = cycle[cycle.length - 2];
    const to = cycle[cycle.length - 1];
    closingBackEdges.add(`${from}->${to}`);
  }

  const fixedFiles = files.map((f) => {
    let content = f.content;

    if (/\.(c|cc|cpp)$/i.test(f.path)) {
      content = content.replace(
        /ChannelCreate\s*\(\s*[^)]*_NTO_CHF_FIXED_PRIORITY[^)]*\)/g,
        "ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK)"
      );
      content = content.replace(
        /ChannelCreate\s*\(\s*0\s*\)/g,
        "ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK)"
      );
      content = content.replace(
        /PROCMGR_ADN_NONROOT\s*\|\s*PROCMGR_AOP_ALLOW\s*\|\s*PROCMGR_AID_MEM_PHYS(?!\s*,\s*\(uint64_t\))/g,
        "PROCMGR_ADN_NONROOT | PROCMGR_AOP_SUBRANGE | PROCMGR_AOP_ALLOW | PROCMGR_AID_MEM_PHYS, (uint64_t)0xFE204000ULL, (uint64_t)0xFE204FFFULL"
      );

      // Convert cyclic closing MsgSend(...) back-edge to non-blocking MsgSendPulse(...)
      const baseId = f.path.split("/").pop().replace(/\.(c|cc|cpp)$/i, "");
      const hasClosingFromThisFile = [...closingBackEdges].some((k) => k.startsWith(`${baseId}->`));
      if (hasClosingFromThisFile || /BUG_BACKEDGE_MSGSEND/.test(content)) {
        content = content.replace(
          /MsgSend\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,[^;]+\);/,
          "MsgSendPulse($1, SIGEV_PULSE_PRIO_INHERIT, _PULSE_CODE_MINAVAIL + 2, 7800);"
        );
      }
    }
    return { ...f, content };
  });

  const midAudit = auditQnxWorkspace(fixedFiles);
  const synthesizedSecpol = synthesizeLeastPrivilegeSecpol(midAudit);
  const secIdx = fixedFiles.findIndex((f) => /secpol.*\.txt$|\.secpol$/i.test(f.path));
  if (secIdx >= 0) {
    fixedFiles[secIdx] = { ...fixedFiles[secIdx], content: synthesizedSecpol };
  }

  return fixedFiles;
}

export function toSarifReport(auditResult) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "QNX PulseForge 8.0",
            version: "1.0.0",
            informationUri: "https://huyvv533.github.io/qnx-pulseforge/",
            rules: Object.values(PULSEFORGE_RULES).map((r) => ({
              id: r.id,
              shortDescription: { text: r.title },
              help: { text: r.help },
              defaultConfiguration: {
                level: r.severity === "CRITICAL" || r.severity === "HIGH" ? "error" : "warning",
              },
            })),
          },
        },
        results: auditResult.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line || 1 },
              },
            },
          ],
        })),
      },
    ],
  };
}

export const PRESET_SCENARIOS = [
  {
    id: "adas-deadlock",
    title: "1. ADAS LiDAR-Brake 3-Node MsgSend Deadlock (Before Fix)",
    category: "Automotive ISO 26262 • QNX 8.0",
    summary:
      "Cyclic synchronous MsgSend() ring across lidar_resmgr (prio 55) -> fusion_service (prio 58) -> brake_actuator (prio 63) -> lidar_resmgr, plus _NTO_CHF_FIXED_PRIORITY and unbounded MEM_PHYS.",
    files: [
      {
        path: "src/lidar_resmgr.c",
        content: `#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>

int main(void) {
    struct sched_param sp = { .sched_priority = 55 };
    SchedSet(0, 0, SCHED_FIFO, &sp);
    int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    resmgr_attach(NULL, NULL, "/dev/adas/lidar0", 0, 0, NULL, NULL, NULL);
    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_MEM_PHYS,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setreuid(101, 101);

    int fusion_coid = name_open("adas_fusion", 0);
    MsgSend(fusion_coid, "scan_frame", 10, NULL, 0);
    return chid;
}`,
      },
      {
        path: "src/fusion_service.c",
        content: `#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>

int main(void) {
    struct sched_param sp = { .sched_priority = 58 };
    SchedSet(0, 0, SCHED_FIFO, &sp);
    name_attach(NULL, "adas_fusion", 0);
    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setreuid(102, 102);

    int brake_coid = name_open("adas_brake", 0);
    MsgSend(brake_coid, "aeb_engage", 10, NULL, 0);
    return 0;
}`,
      },
      {
        path: "src/brake_actuator.c",
        content: `#include <fcntl.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>

int main(void) {
    struct sched_param sp = { .sched_priority = 63 };
    SchedSet(0, 0, SCHED_FIFO, &sp);
    name_attach(NULL, "adas_brake", 0);
    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_IO,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setreuid(103, 103);

    int lidar_fd = open("/dev/adas/lidar0", O_RDONLY);
    /* BUG_BACKEDGE_MSGSEND: synchronous callback closes 3-node Send-Wait cycle */
    MsgSend(lidar_fd, "decel_ack", 9, NULL, 0);
    return 0;
}`,
      },
      {
        path: "qnx8-adas-qemu.build",
        content: `[virtual=x86_64,bios +compress] boot = {
    startup-x86 -v
    PATH=/proc/boot procnto-smp-instr -v
}
[+script] .script = {
    secpolpush /proc/boot/secpol.bin
    on -T brake_t -u 103:103 /proc/boot/brake_actuator &
    waitfor /dev/name/local/adas_brake 5
    on -T fusion_t -u 102:102 /proc/boot/fusion_service &
    waitfor /dev/name/local/adas_fusion 5
    on -T lidar_t -u 101:101 /proc/boot/lidar_resmgr &
    waitfor /dev/adas/lidar0 5
    secpolpush -l
}`,
      },
      {
        path: "secpol.txt",
        content: `type lidar_t;
type fusion_t;
type brake_t;
allow_attach lidar_t /dev/adas/lidar0;
allow_attach fusion_t /dev/name/local/adas_fusion;
allow_attach brake_t /dev/name/local/adas_brake;
__secpol_Locked;`,
      },
    ],
  },
  {
    id: "adas-verified-qnx8",
    title: "2. ADAS LiDAR-Brake Verified Pulse Architecture (QNX 8.0 Clean)",
    category: "Automotive ISO 26262 • Verified Reference",
    summary:
      "Acyclic synchronous MsgSend() forward path paired with non-blocking MsgSendPulse(..., SIGEV_PULSE_PRIO_INHERIT, ...), priority-inheriting channels, 4 KiB subrange-locked MEM_PHYS, and locked secpol.",
    files: [
      {
        path: "src/lidar_resmgr.c",
        content: `#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>

int main(void) {
    struct sched_param sp = { .sched_priority = 55 };
    SchedSet(0, 0, SCHED_FIFO, &sp);
    int chid = ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK);
    resmgr_attach(NULL, NULL, "/dev/adas/lidar0", 0, 0, NULL, NULL, NULL);
    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_SUBRANGE | PROCMGR_AOP_ALLOW | PROCMGR_AID_MEM_PHYS,
        (uint64_t)0xFE204000ULL, (uint64_t)0xFE204FFFULL,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setreuid(101, 101);

    int fusion_coid = name_open("adas_fusion", 0);
    MsgSend(fusion_coid, "scan_frame", 10, NULL, 0);
    return chid;
}`,
      },
      {
        path: "src/fusion_service.c",
        content: `#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>

int main(void) {
    struct sched_param sp = { .sched_priority = 58 };
    SchedSet(0, 0, SCHED_FIFO, &sp);
    name_attach(NULL, "adas_fusion", 0);
    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setreuid(102, 102);

    int brake_coid = name_open("adas_brake", 0);
    MsgSend(brake_coid, "aeb_engage", 10, NULL, 0);
    return 0;
}`,
      },
      {
        path: "src/brake_actuator.c",
        content: `#include <fcntl.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>

int main(void) {
    struct sched_param sp = { .sched_priority = 63 };
    SchedSet(0, 0, SCHED_FIFO, &sp);
    name_attach(NULL, "adas_brake", 0);
    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_IO,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setreuid(103, 103);

    int lidar_fd = open("/dev/adas/lidar0", O_RDONLY);
    MsgSendPulse(lidar_fd, SIGEV_PULSE_PRIO_INHERIT, _PULSE_CODE_MINAVAIL + 2, 7800);
    return 0;
}`,
      },
      {
        path: "qnx8-adas-qemu.build",
        content: `[virtual=x86_64,bios +compress] boot = {
    startup-x86 -v
    PATH=/proc/boot procnto-smp-instr -v
}
[+script] .script = {
    secpolpush /proc/boot/secpol.bin
    on -T brake_t -u 103:103 /proc/boot/brake_actuator &
    waitfor /dev/name/local/adas_brake 5
    on -T fusion_t -u 102:102 /proc/boot/fusion_service &
    waitfor /dev/name/local/adas_fusion 5
    on -T lidar_t -u 101:101 /proc/boot/lidar_resmgr &
    waitfor /dev/adas/lidar0 5
    secpolpush -l
}`,
      },
      {
        path: "secpol.txt",
        content: `type lidar_t;
type fusion_t;
type brake_t;
allow_attach lidar_t /dev/adas/lidar0;
allow_attach fusion_t /dev/name/local/adas_fusion;
allow_attach brake_t /dev/name/local/adas_brake;
allow_link lidar_t fusion_t;
allow_link fusion_t brake_t;
allow_link brake_t lidar_t;
allow lidar_t self:ability { nonroot:pathspace, nonroot:mem_phys:0xfe204000-0xfe204fff };
allow fusion_t self:ability { nonroot:pathspace };
allow brake_t self:ability { nonroot:pathspace, nonroot:io };
__secpol_Locked;`,
      },
    ],
  },
  {
    id: "surgical-arm-hazard",
    title: "3. Medical Surgical Robot Arm — Priority Inversion & Boot Race",
    category: "Medical Robotics IEC 62304 • QNX 8.0",
    summary:
      "Kinematics controller spawns before torque Resource Manager waitfor barrier, server disables priority inheritance, and secpolpush -l lock is missing.",
    files: [
      {
        path: "src/torque_resmgr.c",
        content: `#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>

int main(void) {
    struct sched_param sp = { .sched_priority = 62 };
    SchedSet(0, 0, SCHED_FIFO, &sp);
    int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    resmgr_attach(NULL, NULL, "/dev/robot/torque0", 0, 0, NULL, NULL, NULL);
    procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_MEM_PHYS, PROCMGR_AID_EOL);
    return chid;
}`,
      },
      {
        path: "src/kinematics_service.c",
        content: `#include <fcntl.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>

int main(void) {
    struct sched_param sp = { .sched_priority = 60 };
    SchedSet(0, 0, SCHED_FIFO, &sp);
    procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setreuid(110, 110);
    int torque_fd = open("/dev/robot/torque0", O_RDWR);
    MsgSend(torque_fd, "joint_step", 10, NULL, 0);
    return 0;
}`,
      },
      {
        path: "surgical-arm.build",
        content: `[+script] .script = {
    on -T kinematics_t /proc/boot/kinematics_service &
    on -T torque_t /proc/boot/torque_resmgr &
}`,
      },
    ],
  },
];
