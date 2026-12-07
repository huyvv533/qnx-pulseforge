import { useMemo, useState } from "react";
import {
  PRESET_SCENARIOS,
  QnxVirtualFile,
  auditQnxWorkspace,
  remediateDeadlockAndCapabilities,
  synthesizeLeastPrivilegeSecpol,
  toSarifReport,
} from "./engine/pulseforgeCore.mjs";

type TabId = "topology" | "workbench" | "secpol" | "sarif";

export default function App() {
  const [selectedPresetId, setSelectedPresetId] = useState<string>("adas-deadlock");
  const [files, setFiles] = useState<QnxVirtualFile[]>(() =>
    PRESET_SCENARIOS[0].files.map((f) => ({ ...f }))
  );
  const [activeTab, setActiveTab] = useState<TabId>("topology");
  const [activeFileIdx, setActiveFileIdx] = useState<number>(0);
  const [copiedBanner, setCopiedBanner] = useState<string>("");

  const audit = useMemo(() => auditQnxWorkspace(files), [files]);
  const synthesizedSecpol = useMemo(() => synthesizeLeastPrivilegeSecpol(audit), [audit]);
  const sarifJson = useMemo(() => JSON.stringify(toSarifReport(audit), null, 2), [audit]);

  function loadPreset(presetId: string) {
    const found = PRESET_SCENARIOS.find((p) => p.id === presetId);
    if (!found) return;
    setSelectedPresetId(presetId);
    setFiles(found.files.map((f) => ({ ...f })));
    setActiveFileIdx(0);
  }

  function handleAutoRemediate() {
    const fixed = remediateDeadlockAndCapabilities(files);
    setFiles(fixed);
    setCopiedBanner("Converted cyclic MsgSend() -> MsgSendPulse(SIGEV_PULSE_PRIO_INHERIT), restored Priority Inheritance & locked 4 KiB MEM_PHYS!");
    setTimeout(() => setCopiedBanner(""), 5000);
  }

  function handleFileEdit(newContent: string) {
    setFiles((prev) =>
      prev.map((f, idx) => (idx === activeFileIdx ? { ...f, content: newContent } : f))
    );
  }

  function downloadSarif() {
    const blob = new Blob([sarifJson], { type: "application/sarif+json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "qnx8-pulseforge-report.sarif.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  async function copyText(label: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedBanner(`Copied ${label} to clipboard`);
      setTimeout(() => setCopiedBanner(""), 3000);
    } catch {
      setCopiedBanner(`Ready: ${label}`);
    }
  }

  // Deterministic circular coordinates for the SVG Microkernel IPC Topology
  const nodeCoords = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    const count = Math.max(audit.nodes.length, 1);
    const cx = 270;
    const cy = 165;
    const rx = count === 2 ? 150 : 175;
    const ry = count === 2 ? 0 : 102;
    audit.nodes.forEach((n, idx) => {
      const angle = -Math.PI / 2 + (idx * 2 * Math.PI) / count;
      map.set(n.id, {
        x: Math.round(cx + rx * Math.cos(angle)),
        y: Math.round(cy + (count === 2 ? (idx === 0 ? -55 : 55) : ry * Math.sin(angle))),
      });
    });
    return map;
  }, [audit.nodes]);

  const cycleEdgeSet = useMemo(() => {
    const s = new Set<string>();
    for (const cyc of audit.cycles) {
      for (let i = 0; i + 1 < cyc.length; i++) {
        s.add(`${cyc[i]}->${cyc[i + 1]}`);
      }
    }
    return s;
  }, [audit.cycles]);

  return (
    <div className="app-shell">
      <header className="top-hero">
        <div>
          <div className="brand-badge-row">
            <span className="pill pill-azure">QNX SDP 8.0 • procnto-smp-instr</span>
            <span className="pill pill-gold">Developer Tooling &amp; Host Verifier</span>
            <span className="pill pill-emerald">x86_64 QEMU &amp; aarch64le Targets</span>
          </div>
          <h1>QNX PulseForge 8.0</h1>
          <p>
            Static Microkernel IPC Send-Hierarchy Deadlock Verifier, Priority-Inheritance Auditor,{" "}
            <code>secpol</code> Least-Privilege Security Policy Compiler &amp; <code>mkifs</code>{" "}
            Boot Race Inspector.
          </p>
        </div>

        <div className="hero-actions">
          {audit.findings.length > 0 && (
            <button
              id="btn-auto-remediate"
              type="button"
              className="btn btn-gold"
              onClick={handleAutoRemediate}
            >
              ⚡ Auto-Remediate Deadlock &amp; Lock secpol
            </button>
          )}
          <a className="btn btn-primary" href="./codelab.html">
            📘 Open QNX 8.0 Interactive Codelab
          </a>
          <a
            className="btn btn-outline"
            href="https://github.com/huyvv533/qnx-pulseforge"
            target="_blank"
            rel="noreferrer"
          >
            GitHub (MIT)
          </a>
        </div>
      </header>

      {copiedBanner && (
        <div
          role="status"
          style={{
            marginTop: 12,
            padding: "10px 16px",
            borderRadius: 12,
            background: "#ecfdf5",
            border: "1px solid #10b981",
            color: "#065f46",
            fontWeight: 700,
            fontSize: 13,
          }}
        >
          ✓ {copiedBanner}
        </div>
      )}

      <section aria-label="QNX 8.0 Reference Scenarios" className="scenario-bar">
        {PRESET_SCENARIOS.map((sc) => (
          <button
            key={sc.id}
            id={`preset-${sc.id}`}
            type="button"
            className={`scenario-card ${selectedPresetId === sc.id ? "active" : ""}`}
            onClick={() => loadPreset(sc.id)}
          >
            <div className="scenario-cat">{sc.category}</div>
            <div className="scenario-title">{sc.title}</div>
            <p className="scenario-desc">{sc.summary}</p>
          </button>
        ))}
      </section>

      <section
        aria-live="polite"
        className={`verdict-strip ${audit.findings.length === 0 ? "verdict-pass" : "verdict-fail"}`}
      >
        <div>
          <strong style={{ fontSize: 15 }}>
            {audit.findings.length === 0
              ? "✅ VERIFIED QNX 8.0 SAFETY PASS — 0 Synchronous MsgSend Cycles & Locked Mandatory secpol"
              : `🚨 MICROKERNEL SAFETY GATE BLOCKED — ${audit.counts.CRITICAL} CRITICAL, ${audit.counts.HIGH} HIGH Hazards Detected`}
          </strong>
          <div style={{ fontSize: 12.5, color: "#334155", marginTop: 2 }}>
            {audit.cycles.length > 0
              ? `Blocking Send-Wait Ring: ${audit.cycles[0].join(" → ")} (all threads deadlock in STATE_SEND / STATE_REPLY)`
              : "All inter-process MsgSend() chains form a strict DAG; reverse notifications use non-blocking MsgSendPulse()."}
          </div>
        </div>
        <div className="kpi-row">
          <div className="kpi-chip">Processes: {audit.nodes.length}</div>
          <div className="kpi-chip">IPC Channels: {audit.edges.length}</div>
          <div className="kpi-chip">Sync Cycles: {audit.cycles.length}</div>
          <div className="kpi-chip">Findings: {audit.findings.length}</div>
        </div>
      </section>

      <div
        className="tablist-scroller"
        role="tablist"
        aria-label="QNX PulseForge Verification Workbench"
      >
        <button
          id="tab-topology"
          type="button"
          role="tab"
          className="tab-btn"
          aria-selected={activeTab === "topology"}
          onClick={() => setActiveTab("topology")}
        >
          1. Microkernel IPC Topology &amp; Findings ({audit.findings.length})
        </button>
        <button
          id="tab-workbench"
          type="button"
          role="tab"
          className="tab-btn"
          aria-selected={activeTab === "workbench"}
          onClick={() => setActiveTab("workbench")}
        >
          2. QNX 8.0 C / .build / secpol Workbench ({files.length} files)
        </button>
        <button
          id="tab-secpol"
          type="button"
          role="tab"
          className="tab-btn"
          aria-selected={activeTab === "secpol"}
          onClick={() => setActiveTab("secpol")}
        >
          3. Auto-Synthesized secpol.txt Compiler
        </button>
        <button
          id="tab-sarif"
          type="button"
          role="tab"
          className="tab-btn"
          aria-selected={activeTab === "sarif"}
          onClick={() => setActiveTab("sarif")}
        >
          4. OASIS SARIF 2.1.0 &amp; Host CLI
        </button>
      </div>

      {activeTab === "topology" && (
        <section role="tabpanel" aria-labelledby="tab-topology" className="tabpanel-card">
          <div className="split-grid">
            <div className="graph-box">
              <div className="graph-header">
                <strong style={{ fontSize: 14 }}>
                  Native Message-Passing Graph (<code>MsgSend</code> vs <code>MsgSendPulse</code>)
                </strong>
                <div style={{ display: "flex", gap: 8 }}>
                  <span className="pill pill-crimson">Solid = Blocking MsgSend</span>
                  <span className="pill pill-emerald">Dashed = Async MsgSendPulse</span>
                </div>
              </div>

              <svg
                viewBox="0 0 540 330"
                style={{ width: "100%", height: "auto", display: "block" }}
                role="img"
                aria-label="QNX 8.0 Inter-Process Communication Directed Graph"
              >
                <defs>
                  <marker id="arrow-sync" markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto">
                    <path d="M0,0 L9,4.5 L0,9 Z" fill="#0284c7" />
                  </marker>
                  <marker id="arrow-deadlock" markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto">
                    <path d="M0,0 L9,4.5 L0,9 Z" fill="#dc2626" />
                  </marker>
                  <marker id="arrow-pulse" markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto">
                    <path d="M0,0 L9,4.5 L0,9 Z" fill="#10b981" />
                  </marker>
                </defs>

                {audit.edges.map((edge, idx) => {
                  const p1 = nodeCoords.get(edge.from);
                  const p2 = nodeCoords.get(edge.to);
                  if (!p1 || !p2) return null;
                  const inCycle = edge.blocking && cycleEdgeSet.has(`${edge.from}->${edge.to}`);
                  const dx = p2.x - p1.x;
                  const dy = p2.y - p1.y;
                  const len = Math.hypot(dx, dy) || 1;
                  const startX = p1.x + (dx / len) * 56;
                  const startY = p1.y + (dy / len) * 32;
                  const endX = p2.x - (dx / len) * 58;
                  const endY = p2.y - (dy / len) * 34;
                  const midX = (startX + endX) / 2;
                  const midY = (startY + endY) / 2 - 8;

                  const stroke = !edge.blocking ? "#10b981" : inCycle ? "#dc2626" : "#0284c7";
                  const marker = !edge.blocking
                    ? "url(#arrow-pulse)"
                    : inCycle
                    ? "url(#arrow-deadlock)"
                    : "url(#arrow-sync)";

                  return (
                    <g key={`${edge.from}-${edge.to}-${idx}`}>
                      <line
                        x1={startX}
                        y1={startY}
                        x2={endX}
                        y2={endY}
                        stroke={stroke}
                        strokeWidth={inCycle ? 3.4 : 2.5}
                        strokeDasharray={edge.blocking ? undefined : "7 5"}
                        markerEnd={marker}
                      />
                      <rect
                        x={midX - 48}
                        y={midY - 10}
                        width={96}
                        height={19}
                        rx={6}
                        fill="#ffffff"
                        stroke={stroke}
                        strokeWidth={1}
                      />
                      <text
                        x={midX}
                        y={midY + 3}
                        textAnchor="middle"
                        fontSize="10"
                        fontWeight="700"
                        fill={stroke}
                      >
                        {edge.api}()
                      </text>
                    </g>
                  );
                })}

                {audit.nodes.map((node) => {
                  const pt = nodeCoords.get(node.id) || { x: 270, y: 165 };
                  const inDeadlock = audit.cycles.some((c) => c.includes(node.id));
                  return (
                    <g key={node.id} transform={`translate(${pt.x - 74}, ${pt.y - 30})`}>
                      <rect
                        width={148}
                        height={60}
                        rx={13}
                        fill="#ffffff"
                        stroke={inDeadlock ? "#dc2626" : "#0284c7"}
                        strokeWidth={inDeadlock ? 2.6 : 2}
                      />
                      <text x={74} y={21} textAnchor="middle" fontSize="12" fontWeight="800" fill="#0f172a">
                        {node.id}
                      </text>
                      <text x={74} y={37} textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#0369a1">
                        {node.schedPolicy} • prio {node.priority}
                      </text>
                      <text x={74} y={51} textAnchor="middle" fontSize="9.8" fill="#64748b">
                        domain: {node.domain}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            <div>
              <strong style={{ fontSize: 14, display: "block", marginBottom: 10 }}>
                Static Verification Diagnostics ({audit.findings.length})
              </strong>
              {audit.findings.length === 0 ? (
                <div
                  style={{
                    padding: 20,
                    borderRadius: 14,
                    background: "#ecfdf5",
                    border: "1px solid #6ee7b7",
                    color: "#065f46",
                  }}
                >
                  <strong>0 Invariant Violations Across All 8 QNX 8.0 Safety Rules</strong>
                  <p style={{ margin: "6px 0 0", fontSize: 13 }}>
                    Priority inheritance is active on all channels, synchronous <code>MsgSend()</code>{" "}
                    forms a strict acyclic hierarchy, physical MMIO capabilities are subrange-bounded,{" "}
                    <code>waitfor</code> barriers guard boot dependencies, and <code>secpolpush -l</code>{" "}
                    locks mandatory access control.
                  </p>
                </div>
              ) : (
                <div className="findings-list">
                  {audit.findings.map((f, i) => (
                    <article key={`${f.ruleId}-${i}`} className={`finding-item sev-${f.severity}`}>
                      <div className="finding-head">
                        <span>
                          [{f.severity}] {f.ruleId} • {f.serviceId}
                        </span>
                        <code>
                          {f.file}:{f.line}
                        </code>
                      </div>
                      <div style={{ fontSize: 12.8, color: "#0f172a", marginBottom: 4 }}>
                        {f.message}
                      </div>
                      <div style={{ fontSize: 12, color: "#475569" }}>
                        <strong>Fix:</strong> {f.remediation}
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="qnx-services-caption"
            className="table-wrapper"
          >
            <table className="qnx-table">
              <caption id="qnx-services-caption">
                Discovered QNX 8.0 Processes, Resource Manager Attach Points &amp; procmgr_ability() Grants
              </caption>
              <thead>
                <tr>
                  <th>Process / Binary</th>
                  <th>secpol Domain</th>
                  <th>Real-Time Scheduler</th>
                  <th>Channel Flags</th>
                  <th>Registered Pathspace</th>
                  <th>Non-Root Abilities</th>
                </tr>
              </thead>
              <tbody>
                {audit.nodes.map((n) => (
                  <tr key={n.id}>
                    <th>{n.id}</th>
                    <td>
                      <code>{n.domain}</code>
                    </td>
                    <td>
                      {n.schedPolicy} (prio {n.priority})
                    </td>
                    <td>
                      <code>{n.channelFlags}</code>
                    </td>
                    <td>
                      <code>{n.attachPaths.join(", ") || "client-only"}</code>
                    </td>
                    <td>
                      <code>{n.abilities.join(", ") || "none (locked)"}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {activeTab === "workbench" && (
        <section role="tabpanel" aria-labelledby="tab-workbench" className="tabpanel-card">
          <div className="editor-layout">
            <div>
              <strong style={{ fontSize: 12.5, display: "block", marginBottom: 8 }}>
                QNX 8.0 Target Files
              </strong>
              {files.map((f, idx) => (
                <button
                  key={f.path}
                  type="button"
                  className={`file-list-btn ${idx === activeFileIdx ? "active" : ""}`}
                  onClick={() => setActiveFileIdx(idx)}
                >
                  {f.path}
                </button>
              ))}
            </div>
            <div>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: 8,
                }}
              >
                <label htmlFor="qnx-source-editor" style={{ fontWeight: 800, fontSize: 13.5 }}>
                  Editing <code>{files[activeFileIdx]?.path}</code> (live AST re-verification active)
                </label>
                {audit.findings.length > 0 && (
                  <button type="button" className="btn btn-gold" onClick={handleAutoRemediate}>
                    ⚡ Auto-Fix All Hazards
                  </button>
                )}
              </div>
              <textarea
                id="qnx-source-editor"
                className="code-textarea"
                value={files[activeFileIdx]?.content || ""}
                onChange={(e) => handleFileEdit(e.target.value)}
                spellCheck={false}
              />
            </div>
          </div>
        </section>
      )}

      {activeTab === "secpol" && (
        <section role="tabpanel" aria-labelledby="tab-secpol" className="tabpanel-card">
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 12,
            }}
          >
            <div>
              <strong style={{ fontSize: 15 }}>
                Least-Privilege QNX 8.0 Mandatory Security Policy (<code>secpol.txt</code>)
              </strong>
              <div style={{ fontSize: 12.5, color: "#475569" }}>
                Synthesized directly from <code>resmgr_attach</code>, <code>name_attach</code>, IPC links,
                and subrange-constrained <code>procmgr_ability()</code> calls. Compile with{" "}
                <code>secpolcompile -o secpol.bin secpol.txt</code>.
              </div>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => copyText("secpol.txt", synthesizedSecpol)}
            >
              Copy secpol.txt
            </button>
          </div>
          <pre className="code-pre">{synthesizedSecpol}</pre>
        </section>
      )}

      {activeTab === "sarif" && (
        <section role="tabpanel" aria-labelledby="tab-sarif" className="tabpanel-card">
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 12,
              marginBottom: 14,
            }}
          >
            <div>
              <strong style={{ fontSize: 15 }}>
                OASIS SARIF 2.1.0 Safety Gate &amp; QNX SDP 8.0 Host CLI
              </strong>
              <div style={{ fontSize: 12.5, color: "#475569" }}>
                Run <code>node cli/pulseforge.mjs audit targets/qnx8-adas-safety --sarif pulseforge.sarif.json</code>{" "}
                alongside <code>qcc -Vgcc_ntox86_64</code> and <code>mkifs</code>.
              </div>
            </div>
            <div style={{ display: "flex", gap: 10 }}>
              <button type="button" className="btn btn-primary" onClick={downloadSarif}>
                Download .sarif.json
              </button>
              <button
                type="button"
                className="btn btn-outline"
                onClick={() => copyText("SARIF 2.1.0 JSON", sarifJson)}
              >
                Copy SARIF JSON
              </button>
            </div>
          </div>
          <pre className="code-pre">{sarifJson}</pre>
        </section>
      )}
    </div>
  );
}
