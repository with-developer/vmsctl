# The KISA profile (Unix servers, 2026 guide)

`kisa-2026` checks a host against the Unix server items of the 2026 edition of the guide that Korea's KISA publishes for the
technical vulnerability assessment of critical information infrastructure (CII): U-01 to U-67. It is vmsctl's default profile.

```sh
sudo vmsctl scan                       # kisa-2026, the default
sudo vmsctl scan --lang ko             # Korean titles in the table
vmsctl explain U-02 --lang ko          # what an item looks at, why, how to fix it
```

## What it covers

Every one of the 67 items is in the profile, in the guide's five areas:

| Area | Items |
|---|---|
| Accounts | U-01 to U-13 |
| Files and directories | U-14 to U-33 |
| Services | U-34 to U-63 |
| Patches | U-64 |
| Logs | U-65 to U-67 |

**39 items are decided by vmsctl** (PASS or FAIL, with the evidence: the file, the line, the value). **17 are decided in part**: their
automatic checks can fail the item, and a person reviews the rest, so a host that passes the checks shows the item as `MANUAL`.
**11 are a person's call** (U-07, U-08, U-09, U-28, U-45, U-46, U-49, U-56, U-62, U-64, U-66: which accounts and groups are needed, who may
connect, which versions and patches are current, what the login banner and the log policy say): vmsctl lists what to look at, such as the
accounts, the listening sockets, the banner files or the automatic update services, and the item stays `MANUAL`. vmsctl never guesses a
`PASS`: what it cannot decide is `MANUAL` or `ERROR`.

The titles are vmsctl's own short wording, and so is the guidance; the item IDs and their importance are the guide's. For the official
criteria of an item, read the guide. The 2026 edition renumbered the items of the 2021 edition (U-01 to U-72): the web server items moved
to a section of their own, and some are new (U-13 the password hash, U-63 sudo, U-65 time synchronisation, U-67 the log directory).

## Preparing an assessment

1. **Scan** every server (`sudo vmsctl scan --format json --output web-01.json`), or have them send their results to a
   [fleet server](fleet.md).
2. **Review the `MANUAL` items** and record each verdict as an [attestation](configuration.md#attestations) in `vmsctl.yaml`: who
   looked, when, why, until when. The item then shows `PASS` or `FAIL` with `statusSource: attested`, and the attestation stops applying
   when what the item shows changes.
3. **Accept a result you will not change** with a [waiver](configuration.md#waivers), with a reason and an expiry date: the item shows
   `WAIVED`, with the waiver's reason next to it.
4. **Hand over the results:**
   - one HTML report for all the servers, a single file to mail or archive: `vmsctl report results/*.json -o kisa.html`, or from a
     fleet server `vmsctl report --server https://vmsctl.example.org:8443 --token-file read.token --profile kisa-2026 -o kisa.html`;
   - from the dashboard, as sheets: the matrix of every item on every server, and the remediation plan (a row for each item that fails
     on a server, with the checks that fail there and how to fix them).

The generated [list of the items](https://with-developer.github.io/vmsctl/ko/kisa/) (in Korean) shows, for each, the checks behind it.
