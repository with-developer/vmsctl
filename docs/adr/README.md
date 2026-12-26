# Architecture Decision Records

One file per decision: `NNNN-short-title.md` with Status, Date, Context, Decision and
Consequences. Don't edit an accepted ADR to change a decision — add a new ADR that supersedes it.

| ADR | Decision |
|---|---|
| [0001](0001-go-single-binary-outbound-agent.md) | Go, single binaries, outbound agents |
| [0002](0002-cli-first.md) | Ship a standalone CLI first; fleet mode reuses it |
| [0003](0003-checks-and-control-mappings.md) | Separate checks from control mappings |
| [0004](0004-observation-only.md) | Observation-only scanning |
| [0005](0005-license-apache-2.md) | License: Apache-2.0 |
| [0006](0006-rule-format-evaluation-results.md) | Rule format (CEL), evaluation, statuses and result schema v1 |
| [0007](0007-kisa-2026-edition.md) | The KISA profile targets the 2026 edition (U-01–U-67) |
| [0008](0008-package-service-socket-facts.md) | Package, service and socket facts: files first, live state gated by `target.live` |
| [0009](0009-bounded-filesystem-walk.md) | Bounded filesystem walks: local filesystems only, partial lists never pass |
| [0010](0010-fleet-server-and-dashboard.md) | Fleet server and dashboard: hosts push results first, the outbound agent comes later (accepted) |
| [0011](0011-scan-container-images.md) | Scanning container images from a tar: strict, in memory, bounded, no daemon (accepted) |
| [0012](0012-policy-packs.md) | Policy packs: your own checks and profiles (accepted) |
| [0013](0013-essentials-profile.md) | The essentials profile: a short neutral baseline next to kisa-2026 (accepted) |
| [0014](0014-the-outbound-agent.md) | The outbound agent: on-demand scans only, HTTPS long polling, no new dependency (accepted) |
| [0015](0015-dashboard-sign-in.md) | Signing in to the dashboard: roles with the first writing feature, an authenticating proxy for OIDC (accepted) |
| [0016](0016-images-and-packs-in-the-fleet-server.md) | Images and policy-pack results in the fleet server (accepted) |
| [0017](0017-rename-to-vmsctl.md) | The project is renamed from hostlint to vmsctl: what changes, what keeps the old name, what is accepted both ways (accepted) |
| [0018](0018-fix-text-comes-from-the-rules.md) | Fix text comes from the rules, not from a host; no shell commands in rules (accepted) |
| [0019](0019-fix-text-trusted-per-check.md) | Fix text is trusted per check, in every place that shows a result from elsewhere; amends 0018 (accepted) |
| [0020](0020-oci-layout-directories.md) | Scanning an OCI layout directory: one flag, read through an os.Root, only regular files (accepted) |
| [0021](0021-built-in-checks-under-a-pack-control.md) | A built-in check under a policy pack's control shows its rule's fix; amends 0019 (accepted) |
| [0022](0022-built-in-titles-come-from-the-rules.md) | A built-in control's titles and severity come from the rules, not from a result (accepted) |
| [0023](0023-waivers-on-the-server.md) | Waivers kept by the fleet server: one asset each, applied as of a time over untouched rows, made by a new `admin` scope (accepted) |
| [0024](0024-scan-ids-kept-by-a-mark.md) | Scan IDs are never given again: a mark and a trigger instead of rebuilding `scans`; `hosts` keeps its rebuild (accepted) |
| [0025](0025-reported-statuses-in-memory.md) | What the hosts reported is kept in memory for the trend, and nothing that can change is (accepted) |
| [0026](0026-a-check-that-panics.md) | A check whose evaluation panics is an ERROR that nothing hides; amends 0006 (accepted) |
| [0027](0027-image-contents-read-on-demand.md) | The contents of an image's files are read from its layers when a collector asks; amends 0011 (accepted) |
| [0028](0028-the-latest-result-of-each-profile.md) | On the server, the latest result is of a host and a profile, not of a host; amends 0010 (accepted) |
