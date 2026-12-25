/*
Command vmsctl checks a Linux host's security configuration against hardening baselines and reports a result for
every control, with the evidence behind each verdict: the value, the file and the line it came from.

It covers the 2026 edition of Korea's KISA CII technical vulnerability guide (Unix U-01 to U-67), the US DISA STIG
for Ubuntu 22.04 and RHEL 9 (the controls a scan can decide), a short essentials baseline, and your own policy as a pack. A
whole fleet can send its results to a server with a web dashboard. Try the dashboard with made-up data in the
[live demo].

vmsctl only observes:

  - A scan never changes the host. Rules are data, not scripts, and cannot run commands.
  - Password hashes, private keys and tokens never reach a result, a log or an error.
  - What cannot be decided is reported as ERROR or MANUAL, never as a guessed PASS.

# Install

Releases have Linux binaries (amd64 and arm64), .deb and .rpm packages, a container image, SBOMs and signed
checksums; the [install guide] shows how to verify them. To build from source instead:

	go install github.com/with-developer/vmsctl/cmd/vmsctl@latest

A binary built this way has every command, but its server shows no dashboard: a release has the dashboard
built in. sudo does not search the Go bin directory, so run it as sudo "$(go env GOPATH)/bin/vmsctl" where the
examples below say sudo vmsctl.

# Usage

Scan the running host against the KISA profile and list what failed:

	sudo vmsctl scan

Choose a profile, a format and the severity that fails the run:

	sudo vmsctl scan --profile essentials --format json --output web-01.json --fail-on high

Scan once without the profile, parameters, waivers and attestations of a vmsctl.yaml, for a baseline to compare with:

	sudo vmsctl scan --no-config

Scan a root filesystem mounted elsewhere, or a container image from the archive docker save wrote (nothing is
mounted or run):

	sudo vmsctl scan --root /mnt/snapshot
	docker save app:1.4 -o app.tar && vmsctl scan --image-tar app.tar --fail-on high

Read what a control or a check looks at and how to fix a failure, in English or Korean:

	vmsctl explain U-02
	vmsctl explain ssh.permit-root-login --lang ko

With a release, start the fleet server with a made-up fleet of twelve hosts, and open the address it prints
to see the dashboard:

	vmsctl server demo

# Commands

  - scan: check this host, a mounted root filesystem or a container image against one or more profiles
  - explain: what a control or a check is for, and how to fix a failure
  - diff: what changed between two scans of a host
  - report: merge the JSON results of many hosts into one HTML report
  - pack: test and inspect a policy pack, a directory of your own checks and profiles
  - server: run the fleet server and dashboard that collect scan results
  - push: send scan results to a server
  - agent: scan this host when someone asks from the dashboard; the agent dials out, the server never connects
  - key: make the key a host signs its results with
  - version: print the version and build information

Run vmsctl help COMMAND for the flags and examples of each.

# Output and exit status

A scan prints a table by default, or JSON (with a JSON Schema), SARIF, JUnit, Markdown or CSV. The exit status is
0 when nothing at or above --fail-on failed, 1 when a control at or above it failed or could not be checked
(ERROR), 2 for a usage error or a scan that could not run, and 130 when it was interrupted.

# Documentation

  - [README]: what a scan looks like, the dashboard and a quick start
  - [Rule reference]: every check and the controls it maps to
  - [Fleet server]: pushing results, the dashboard, the agent
  - [Using in CI]: the GitHub Action, SARIF and image gates
  - [Policy packs]: your own checks and profiles

[live demo]: https://with-developer.github.io/vmsctl/demo/
[install guide]: https://github.com/with-developer/vmsctl#install
[README]: https://github.com/with-developer/vmsctl#readme
[Rule reference]: https://github.com/with-developer/vmsctl/blob/main/docs/rules.md
[Fleet server]: https://github.com/with-developer/vmsctl/blob/main/docs/fleet.md
[Using in CI]: https://github.com/with-developer/vmsctl/blob/main/docs/ci.md
[Policy packs]: https://github.com/with-developer/vmsctl/blob/main/docs/packs.md
*/
package main
