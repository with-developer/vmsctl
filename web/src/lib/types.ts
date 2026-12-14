// What the server's read API returns (internal/server/query.go, api.go).
export type Status = "FAIL" | "ERROR" | "MANUAL" | "WAIVED" | "PASS" | "NOT_APPLICABLE";
export const STATUSES: Status[] = ["FAIL", "ERROR", "MANUAL", "WAIVED", "PASS", "NOT_APPLICABLE"];
export type Counts = Partial<Record<Status, number>>;

export interface HostSummary {
  id: number;
  name: string;
  hostId: string;
  lastScanAt: string;
  latestScan: number;
  counts: Counts;
  score: number | null;
  stale: boolean;
  signed: boolean;
  keyFingerprint?: string;
  /** The profile the counts are of, and whether the host scanned with another one (it has no counts here). */
  profile?: string;
  otherProfile?: boolean;
  /** What the host's latest result says of itself. */
  os?: string;
  labels?: Record<string, string>;
  /** "host", or "image" for a container image (ADR 0016); an image has no host ID and its scans say which tag and image ID they were of. */
  kind?: "host" | "image";
  imageRef?: string;
  imageDigest?: string;
  /** The host's agent polled lately (ADR 0014). */
  agentOnline?: boolean;
  /** The pass rate of the host's latest scans, oldest first. */
  trend?: number[];
}
export interface TrendPoint { at: string; hosts: number; failing: number; score: number | null; counts: Counts; worse?: number; fixed?: number }
export interface ControlRow { profile: string; id: string; title: string; titleKo?: string; severity: string; status: Status; area?: string }
export interface ScanRow { id: number; receivedAt: string; startedAt: string; toolVersion: string; counts: Counts; score: number | null; signed: boolean; imageRef?: string; imageDigest?: string }
export interface PackInfo { name: string; version: string; digest: string }
export interface HostDetail extends HostSummary { profiles?: string[]; controls: ControlRow[]; scans: ScanRow[]; packs?: PackInfo[] }
export interface ScanJob { id: number; profile: string; state: "queued" | "claimed" | "done" | "failed" | "expired"; createdAt: string; finishedAt?: string; scan?: number; error?: string }
export interface AgentInfo { online: boolean; profiles: string[]; job?: ScanJob }
export interface FailingControl { profile: string; id: string; title: string; titleKo?: string; severity: string; hosts: number; gain?: number }
export interface RegressedControl { hostId: number; host: string; profile: string; id: string; title: string; titleKo?: string; severity: string; status: Status; receivedAt: string }
export interface Overview {
  hosts: number; hostsFailing: number; hostsStale: number; counts: Counts; score: number | null;
  topFailing: FailingControl[]; recentRegressions: RegressedControl[]; recentFixes?: RegressedControl[]; staleAfterDays: number;
  profile?: string; hostsOther?: number;
}
export interface CheckChange { ref: string; title: string; old: Status | ""; new: Status | "" }
export interface ControlChange { profile: string; id: string; title: string; titleKo?: string; severity: string; old: Status | ""; new: Status | ""; checks: CheckChange[] }
export interface Diff {
  old: { file: string; scanned: string }; new: { file: string; scanned: string }; notes: string[];
  regressed: ControlChange[]; fixed: ControlChange[]; changed: ControlChange[]; added: ControlChange[]; removed: ControlChange[]; unchanged: number;
}
// The stored result document: only the parts the dashboard shows. Every string is host text.
export interface Evidence { key: string; text: string; source?: string }
export interface DocCheck { ref: string; id?: string; title: string; titleKo?: string; status: Status; reason?: string; reasonKo?: string; remediation?: string; remediationKo?: string; evidence?: Evidence[]; evidenceOmitted?: number }
export interface DocControl { profile: string; id: string; reason?: string; checks: string[]; waiver?: { reason: string; expires: string } }
/** A profile the scan used, as the result names it (internal/engine ProfileInfo): a control waiver names its revision, and a pack's its digest. */
export interface DocProfile { id: string; revision: number; digest?: string; title?: string }
export interface ScanDoc { profiles?: DocProfile[]; controls: DocControl[]; checks: DocCheck[] }

export interface ControlSummary { profile: string; id: string; title: string; titleKo?: string; severity: string; counts: Counts; area?: string }
export interface ControlHost { hostId: number; host: string; status: Status; stale: boolean; scanId: number; failingSince?: string; failingChecks?: string[] }
export interface CheckInfo {
  id: string; title: string; titleKo?: string; description: string; rationale: string; remediation: string;
  descriptionKo?: string; rationaleKo?: string; remediationKo?: string; // the rule's Korean text, where it has it
}
export interface ControlInfo { titleKo?: string; manual?: string; manualKo?: string; checks: CheckInfo[] }
export interface ControlDetail extends ControlSummary { hosts: ControlHost[]; checkFails?: Record<string, number> }
export interface MatrixControl { profile: string; id: string; title: string; titleKo?: string; severity: string; area?: string }
export interface MatrixHost { id: number; name: string; stale: boolean; statuses: string }
export interface Matrix { controls: MatrixControl[]; hosts: MatrixHost[]; profile?: string; other?: number }
export interface ProfileFleet { hosts: number; failing: number; counts: Counts; score: number | null }
export interface ProfileUse { id: string; hosts: number; fleet?: ProfileFleet; title?: string; titleKo?: string; controls?: number; standardControls?: number }
export interface ProfileList { profiles: ProfileUse[]; default: string; titles: Record<string, string> }
