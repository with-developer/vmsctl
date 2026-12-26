// What the server's read API returns (internal/server/query.go, api.go).
export type Status = "FAIL" | "ERROR" | "MANUAL" | "WAIVED" | "PASS" | "NOT_APPLICABLE";
export const STATUSES: Status[] = ["FAIL", "ERROR", "MANUAL", "WAIVED", "PASS", "NOT_APPLICABLE"];
export type Counts = Partial<Record<Status, number>>;

/** A host's latest result of a profile: the scan it is of, and whether it is stale. */
export interface ProfileResult { profile: string; scan: number; receivedAt: string; stale: boolean }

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
  /** The host's latest result of each profile: the counts, lastScanAt, latestScan and stale are those of the profile they are of. */
  results?: ProfileResult[];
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
/** A label of the hosts, "key=value", and how many have it (GET /api/v1/labels). */
export interface LabelUse { label: string; hosts: number }
export interface TrendPoint { at: string; hosts: number; failing: number; score: number | null; counts: Counts; worse?: number; fixed?: number }
/** Who made or revoked a waiver of the server: a token (by the name it had), the command line of the server's machine, or the server. */
export interface Actor { kind: "token" | "cli" | "server"; id?: number; name?: string }
/** The waiver of a control that reads WAIVED: one the server keeps, with its fields, or one of the host's own vmsctl.yaml. */
export interface ControlWaiver { source: "server" | "host"; id?: number; reason?: string; expires?: string; createdAt?: string; createdBy?: Actor }
/** The profile the latest result was made with, where a waiver of the server could be made now: the request sends it back as it was shown,
 * and the server refuses it when a later result has another one (ADR 0023). digest is only of a policy pack's profile. */
export interface Waivable { revision: number; digest?: string }
/** What an answer says of the waivers of a control. The server alone decides what a waiver covers. */
export interface WaivedBy { hostStatus?: Status; waiver?: ControlWaiver; waivable?: Waivable }
export interface ControlRow extends WaivedBy { profile: string; id: string; title: string; titleKo?: string; severity: string; status: Status; area?: string }
export interface ScanRow { id: number; receivedAt: string; startedAt: string; toolVersion: string; counts: Counts; score: number | null; signed: boolean; imageRef?: string; imageDigest?: string }
export interface PackInfo { name: string; version: string; digest: string }
export interface HostDetail extends HostSummary { profiles?: string[]; controls: ControlRow[]; scans: ScanRow[]; packs?: PackInfo[]; /** The host's latest scan, whichever profiles it was made with. */ newestScan?: number }
export interface ScanJob { id: number; profile: string; state: "queued" | "claimed" | "done" | "failed" | "expired"; createdAt: string; finishedAt?: string; scan?: number; error?: string }
export interface AgentInfo { online: boolean; profiles: string[]; job?: ScanJob }
export interface FailingControl { profile: string; id: string; title: string; titleKo?: string; severity: string; hosts: number; gain?: number; /** The first few of them, the lowest pass rate first. */ failingHosts: HostRef[] }
export interface HostRef { id: number; name: string }
/** A host of the overview's table. areas has the counts of each area of a built-in profile (other: of the controls the server does not know); there is none for a pack's. */
export interface OverviewHost extends HostRef { os?: string; lastScanAt: string; stale: boolean; counts: Counts; score: number | null; areas?: Record<string, Counts> }
export interface RegressedControl { hostId: number; host: string; profile: string; id: string; title: string; titleKo?: string; severity: string; status: Status; receivedAt: string }
export interface Overview {
  hosts: number; hostsFailing: number; hostsStale: number; counts: Counts; score: number | null;
  topFailing: FailingControl[]; recentRegressions: RegressedControl[]; recentFixes?: RegressedControl[]; staleAfterDays: number;
  profile?: string; hostsOther?: number;
  /** The hosts with the lowest pass rate, lowest first, and the silent ones that reported last. */
  lowestHosts: OverviewHost[]; silentHosts: (HostRef & { lastScanAt: string })[];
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
export interface DocControl { profile: string; id: string; status?: Status; reason?: string; checks: string[]; waiver?: { reason: string; expires: string } }
/** A profile the scan used, as the result names it (internal/engine ProfileInfo): a control waiver names its revision, and a pack's its digest. */
export interface DocProfile { id: string; revision: number; digest?: string; title?: string }
export interface ScanDoc { profiles?: DocProfile[]; controls: DocControl[]; checks: DocCheck[] }

export interface ControlSummary { profile: string; id: string; title: string; titleKo?: string; severity: string; counts: Counts; area?: string }
export interface ControlHost extends WaivedBy { hostId: number; host: string; status: Status; stale: boolean; scanId: number; failingSince?: string; failingChecks?: string[] }
export interface CheckInfo {
  id: string; title: string; titleKo?: string; description: string; rationale: string; remediation: string;
  descriptionKo?: string; rationaleKo?: string; remediationKo?: string; // the rule's Korean text, where it has it
}
export interface ControlInfo { titleKo?: string; manual?: string; manualKo?: string; checks: CheckInfo[] }
export interface ControlDetail extends ControlSummary { hosts: ControlHost[]; checkFails?: Record<string, number> }
export interface MatrixControl { profile: string; id: string; title: string; titleKo?: string; severity: string; area?: string }
export interface MatrixHost { id: number; name: string; stale: boolean; statuses: string; /** The columns that read W because of a waiver of the server. */ waivedOnServer?: number[] }
export interface Matrix { controls: MatrixControl[]; hosts: MatrixHost[]; profile?: string; other?: number }
export interface ProfileFleet { hosts: number; failing: number; counts: Counts; score: number | null; /** When the latest result of the profile came: the hosts may not be scanned with it any more. */ lastScanAt?: string }
export interface ProfileUse { id: string; hosts: number; fleet?: ProfileFleet; title?: string; titleKo?: string; controls?: number; standardControls?: number }
export interface ProfileList { profiles: ProfileUse[]; default: string; titles: Record<string, string>; /** All the server knows, whatever profile they scanned with. */ hosts: number; images: number }

export type WaiverState = "active" | "stale" | "expired" | "revoked";
/** A waiver the server keeps, with what is true of it now (GET /api/v1/waivers). */
export interface Waiver {
  id: number; batch: string; asset: { id: number; name: string; hostId: string; kind: "host" | "image" };
  profile: string; control: string; title: string; titleKo?: string; severity: string; revision: number; digest?: string;
  reason: string; expires: string; createdAt: string; createdBy: Actor; replaces?: number;
  revokedAt?: string; revokedBy?: Actor; revokeReason?: string; replacedBy?: number;
  state: WaiverState; ending?: boolean; hostStatus: Status | ""; applies: boolean; waivable?: Waivable;
  batchSize: number; batchInForce: number;
}
export interface WaiverList { waivers: Waiver[]; total: number; counts: Record<WaiverState | "ending", number> }
/** A waiver to make: of a control of a host or an image, or in place of another one. */
export type NewWaiver = Waivable & { reason: string; expires: string } & ({ host: number; profile: string; control: string } | { replaces: number });
/** The token the dashboard acts with, and what it may do: what to offer, while the server decides either way. */
export interface Session { authenticated: boolean; name?: string; scope?: string; canScan?: boolean; canWaive?: boolean; canDelete?: boolean }
/** What deleting the results of a profile of a host did: the scans deleted, those kept for their other profiles, and the waivers revoked. */
export interface DeletedResults { host: number; profile: string; scans: number; kept: number; waivers: number }
