# vmsctl documentation

[한국어](README.ko.md)

## Using vmsctl

| | |
|---|---|
| [Scanning container images](images.md) | `--image-tar`: what an image scan covers, the limits, sending the result to a server |
| [Using vmsctl in CI](ci.md) | exit codes, the GitHub Action, GitLab CI, any other CI |
| [Running vmsctl as a container](container.md) | the release image, what it can scan, verifying it |
| [Scanning a machine image or a snapshot](images-and-snapshots.md) | `--root` on a disk image or a cloud snapshot mounted read-only, before it is promoted |
| [The fleet server and dashboard](fleet.md) | pushing results, the agent for on-demand scans, tokens, signed results, the API, running the server |
| [Configuration](configuration.md) | `vmsctl.yaml`: parameters, waivers, attestations |
| [The KISA profile](kisa.md) | `kisa-2026`: Korea's CII Unix items, what vmsctl decides and what a person reviews, preparing an assessment |
| [The DISA STIG profiles](stig.md) | `stig-ubuntu2204` and `stig-rhel9`: the US baseline for Ubuntu 22.04 and for RHEL 9 and its rebuilds, what they cover and what they do not |
| [Policy packs](packs.md) | your own checks and profiles |
| [Moving from hostlint](migrating-from-hostlint.md) | the rename in v0.27 |
| [How vmsctl compares](comparison.md) | with Lynis, OpenSCAP and Wazuh, and when to pick them |

## Reference

- [Rules and profiles](rules.md): every check and control, with what it looks at, why, and how to fix it (in Korean: [rules.ko.md](rules.ko.md))
- [Facts](facts.md): what the collectors read, for writing your own checks
- [Result schema](../schema/result-v1.schema.json): the JSON result, with a [valid example](../schema/result-v1.example.json)
- [Compatibility](compatibility.md): what stays the same across 1.x, and what can change in any release

## About the project

- [Vision](VISION.md): what vmsctl is for, and what it will not do
- [Roadmap](ROADMAP.md) and [releasing](RELEASING.md)
- [Design decisions](adr/README.md) (ADRs)
- [Contributing](../CONTRIBUTING.md) and [security policy](../SECURITY.md)
