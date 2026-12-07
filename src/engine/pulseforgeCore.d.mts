export interface QnxVirtualFile {
  path: string;
  content: string;
}

export interface QnxServiceNode {
  id: string;
  domain: string;
  file: string;
  priority: number;
  schedPolicy: string;
  channelFlags: string;
  attachPaths: string[];
  abilities: string[];
  memPhysRange: string | null;
}

export interface QnxIpcEdge {
  from: string;
  to: string;
  endpoint: string;
  api: string;
  kind: "MsgSend" | "MsgSendPulse";
  blocking: boolean;
  file: string;
  line: number;
}

export interface QnxFinding {
  ruleId: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  serviceId: string;
  file: string;
  line: number;
  message: string;
  remediation: string;
}

export interface QnxAuditResult {
  targetQnxVersion: string;
  nodes: QnxServiceNode[];
  edges: QnxIpcEdge[];
  cycles: string[][];
  findings: QnxFinding[];
  counts: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
  };
  passed: boolean;
}

export interface QnxPresetScenario {
  id: string;
  title: string;
  category: string;
  summary: string;
  files: QnxVirtualFile[];
}

export const PULSEFORGE_RULES: Record<
  string,
  { id: string; severity: string; title: string; help: string }
>;
export const PRESET_SCENARIOS: QnxPresetScenario[];

export function stripCCommentsPreservingLines(src: string): string;
export function auditQnxWorkspace(files: QnxVirtualFile[]): QnxAuditResult;
export function synthesizeLeastPrivilegeSecpol(auditResult: QnxAuditResult): string;
export function remediateDeadlockAndCapabilities(files: QnxVirtualFile[]): QnxVirtualFile[];
export function toSarifReport(auditResult: QnxAuditResult): Record<string, any>;
