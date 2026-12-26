# Fleet server

> [ADR 0010](adr/0010-fleet-server-and-dashboard.md) has the design: hosts push results, the server stores them,
> answers read requests and serves the dashboard. What stays the same across 1.x (the API under `/api/v1`, the
> agent's protocol, tokens) is in [compatibility.md](compatibility.md#the-server-api).

Hosts scan themselves and **push** the result to a server. The server never connects to a host:
it cannot make one scan, run anything or read anything there.

## Dashboard

`vmsctl server run` serves a web dashboard at its address when the binary was built with it: the
release binaries are, and a source build uses `make build-web` (Node 22). A binary from `go install`
has the API only and says so at `/`. Sign in with a read token (`vmsctl server token create --scope
api`, with the `--db` of the server; one of `--scope operator` or `admin` may do more there, and a host's own token cannot sign in). The dashboard has:

- **Overview**: the pass rate and how many results have each status, the hosts with a failed control and those that stopped reporting
  (each a link to their list), and the pass rate over time, which opens to 7, 30 or 90 days with a mark under each day controls got
  worse or were fixed. Then what to fix first, with the hosts that fail it and what each fix adds to the pass rate; what just got
  worse, was fixed or went silent; and the twelve hosts with the lowest pass rate, with their results by area. When the hosts are
  scanned with several standards, it has the pass rate of each: choosing one shows its numbers on every page but the waivers, which are not split by standard.
- **Hosts**: search by name, filters for the hosts with a failure, those whose result is old and a label, sorting, CSV export. Each host
  has its operating system, labels, pass rate with a trend line of its latest scans, how many controls failed or ended in an error,
  its last result and whether its agent is connected.
- **A host**: its controls, those that failed first, with filters for the status and the area (accounts, files, services, patches,
  logs), and the chosen one beside the list: how it was in the previous scan, the evidence of every check and how to fix it. Also what
  got worse or was fixed since its previous scan (a click opens the control), its history, a comparison of any scan with the one
  before, and a comparison with another host (one built from the same image, say).
- **Images**: the container images that were scanned and sent, with the same pages as a host.
- **Controls**, in three views:
  - the *list*: those that failed on the most hosts first, or by ID; filters for those that failed, those that ended in an error, the
    severity and the standard's area. Each control has a page with its hosts of every status beside how to fix it, what it checks and
    why it matters;
  - the *fix order*: the failing controls, with what fixing each adds to the pass rate. Beside them is the chosen one: the hosts that
    fail it, the longest failing first, each with the checks that fail there and its evidence, and how to fix it, the check that fails
    on the most of those hosts first. A button goes on to the next, and the whole plan exports as CSV, a row per control and host;
  - the *matrix*: every control on every host, marked where each area begins, with the same filters for severity and area, also for
    its CSV export.
- **Waivers**: the [waivers kept by the server](#waivers-kept-by-the-server) that are in force, ending soon, out of date and over. An
  `admin` token makes, replaces and revokes them there.

The pages name each status in words: *Failed*, *Error*, *Manual check*, *Waived*, *Passed* and *Not applicable* are the `FAIL`, `ERROR`,
`MANUAL`, `WAIVED`, `PASS` and `NOT_APPLICABLE` of the command line, the API and the exports.

It is available in English and Korean and follows the system's light or dark theme. Everything a host sent is shown as text. The
filters of the host, control and image lists and of the matrix are in the address: a link shares a filtered list, and both the
browser's back button and the back link of a detail page return to it. The address of a host's page has the control you open, so a
link leads to one finding on one host.

## Try it without any host

```sh
vmsctl server demo
```

starts a server on `127.0.0.1:8443` with a made-up fleet (twelve hosts, two weeks of scans, built from
the real controls: KISA on every host, the essentials baseline on some and the STIG on the Ubuntu 22.04, Rocky Linux 9 and AlmaLinux 9 hosts) and prints a read token to sign in with. The data lives in memory and is gone when
the command ends. It needs a binary with the dashboard (a release binary or `make build-web`).

## Quick start

On the server machine:

```sh
# As root. The database, and the certificate the server makes, live in this directory.
install -d -m 0700 /var/lib/vmsctl

# One token per host. It is shown once; only its hash is kept. --host is the host's name, as hostname prints it there.
vmsctl server token create --db /var/lib/vmsctl/server.db --name web-01 --host web-01

vmsctl server run --db /var/lib/vmsctl/server.db --listen :8443
# listening on https://[::]:8443
# certificate pin: sha256/JSofaoL4gyTKBhYAk1QjTRDCC93WqgtDa3AKhMzYk2U=
```

Give every `vmsctl server` command the same `--db`. Without it a command uses `vmsctl-server.db` in the current
directory, and a token made there does not work on a server that runs with another `--db`. Only `server run` and
`server token create` make a new database, and say so with its full path; the other commands refuse a database that
does not exist, and an empty file. No command adds its tables to a file that holds anything else, such as another
application's SQLite database: it refuses it (exit 2) and changes nothing in it.

Without `--tls-cert` and `--tls-key` the server makes a self-signed certificate next to the
database and prints the pin of its public key. Plain HTTP is allowed only on a loopback address, or
with `--plain-http --behind-proxy` when a TLS proxy is in front.

On each host, scan and send in one command:

```sh
sudo VMSCTL_TOKEN=hlt_ing_... vmsctl scan \
  --push https://vmsctl.example.org:8443 --pin sha256/JSofaoL4gyTKBhYAk1QjTRDCC93WqgtDa3AKhMzYk2U=
```

The scan runs first and its report is printed as usual (`--format`, `--output` and `--fail-on` work as
always); then the result is sent. A result that cannot be sent is an error (exit status 2), and a missing
token is detected before the scan starts. To send a result you saved earlier:

```sh
VMSCTL_TOKEN=hlt_ing_... vmsctl push result.json \
  --server https://vmsctl.example.org:8443 --pin sha256/JSofaoL4gyTKBhYAk1QjTRDCC93WqgtDa3AKhMzYk2U=
```

The token comes from `VMSCTL_TOKEN` or `--token-file`, never from the command line. With a
certificate from a public CA, leave `--pin` out. Run both steps from cron or a systemd timer.
Sending a result the server already has is not an error.

## Scheduled scans

The server never starts a scan; a host scans itself on a schedule and pushes the result. A systemd timer does it
(`/etc/systemd/system/vmsctl-scan.service` and `.timer`):

```ini
# vmsctl-scan.service
[Unit]
Description=vmsctl scan, sent to the fleet server
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
# /usr/bin/vmsctl if you installed the .deb or .rpm package
ExecStart=/usr/local/bin/vmsctl scan --fail-on none --format json --output /dev/null \
  --push https://vmsctl.example.org:8443 --pin sha256/JSofaoL4gyTKBhYAk1QjTRDCC93WqgtDa3AKhMzYk2U= \
  --token-file /etc/vmsctl/token --sign-key /etc/vmsctl/signing-key
NoNewPrivileges=yes
PrivateTmp=yes
```

```ini
# vmsctl-scan.timer
[Unit]
Description=Daily vmsctl scan

[Timer]
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
sudo install -d -m 755 /etc/vmsctl
sudo install -m 600 /dev/null /etc/vmsctl/token      # then put the token in it
sudo vmsctl key generate /etc/vmsctl/signing-key   # prints the public key: bind the token to it with `server token create --key`
sudo systemctl enable --now vmsctl-scan.timer
```

`RandomizedDelaySec` spreads a fleet over two hours (the server limits how fast one token may send), `Persistent`
runs a scan that was missed while the host was off. `--fail-on none` keeps a failing control from marking the unit
failed: a unit that fails means the scan or the sending did not work, and a failure state worth an alert.
`journalctl -u vmsctl-scan` has the output. With cron, the same command in `/etc/cron.d/vmsctl` (`17 3 * * * root ...`).
The server's `--stale-after` webhook tells you about a host that stopped reporting.

## On-demand scans: the agent

A timer scans on a schedule. To scan a host *now* from the dashboard, run `vmsctl agent` on it as a service. The
agent only dials out (the server still never connects to a host): it keeps one HTTPS request open, a long poll, and
the server answers it when someone clicks **Scan now**.

```sh
sudo vmsctl server token create --db /var/lib/vmsctl/server.db --name web-01 --host web-01 --key <public key>   # the host's ingest token, as for --push (--key: the public key `key generate` printed)
sudo vmsctl agent --server https://vmsctl.example.org:8443 --pin sha256/JSofaoL4gyTKBhYAk1QjTRDCC93WqgtDa3AKhMzYk2U= \
  --token-file /etc/vmsctl/token --sign-key /etc/vmsctl/signing-key --allow-profile kisa-2026
```

```ini
# /etc/systemd/system/vmsctl-agent.service
[Unit]
Description=vmsctl agent (scan when the fleet server asks)
Wants=network-online.target
After=network-online.target

[Service]
# /usr/bin/vmsctl if you installed the .deb or .rpm package
ExecStart=/usr/local/bin/vmsctl agent --server https://vmsctl.example.org:8443 --pin sha256/... \
  --token-file /etc/vmsctl/token --sign-key /etc/vmsctl/signing-key --allow-profile kisa-2026
Restart=always
RestartSec=10
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

The server can ask for exactly one thing: a scan with a profile that **this host's own** `--allow-profile` list names
(one to eight built-in profiles), and at most once a minute. It cannot send waivers, parameters, paths or commands:
`vmsctl.yaml` stays a file of the host, and the result goes back as `vmsctl scan --push` sends it: the same
token, the same `--pin`, the same signature. An agent also refuses a request for a profile it does not allow, or one
that comes less than a minute after its last scan, and it tells the server why. A server that is compromised can make
hosts scan more often, up to that limit; nothing else. The agent scans with built-in profiles only: it takes no
`--pack`, does not use `VMSCTL_PACK`, and leaves out the entries of `vmsctl.yaml` for a pack's checks and profiles, so it
can share the environment file and `vmsctl.yaml` of a timer that scans with a pack (name the profile, `profile: x-...`,
in a waiver of a pack's control). The results of a policy pack reach the server from `vmsctl scan --pack ... --push`
(below).

The host has to have sent a result once (`vmsctl scan --push`), and its token has to be bound to it (`--host`): the
agent is the host's token, not a new kind of identity. Scheduled scans keep working next to it.

**Who may ask.** The button needs an **operator** token (`vmsctl server token create --scope operator --any-host
--name ops`), or a dashboard session started with one: an operator reads like an `api` token and may also ask for
scans. A session started with an `api` token sees the host's agent but gets no button. The request is a JSON `POST
/api/v1/hosts/{id}/scan` with `{"profile": "kisa-2026"}`; from a browser session it is accepted only with an `Origin`
that is the server's own site, so a page of another site cannot make it (the session cookie is `SameSite=Strict` as
well); behind a reverse proxy, pass the `Host` header on unchanged. It answers `202` with the job, `409` when no agent of the host polled in the last two minutes or the agent does
not allow the profile, and `429` when a scan of that host was requested less than a minute ago or is still pending.
Every request is in the audit chain (`scan-requested`, with the token that made it and the address). The dashboard
shows the button only for a host whose agent is connected, and follows the request: waiting, scanning, arrived or
failed. A request nobody answers expires after ten minutes. `GET /api/v1/hosts/{id}/agent` has the same state.

## Results of policy packs

A scan made with a [policy pack](packs.md) is sent like any other (`vmsctl scan --pack DIR -p x-acme-baseline --push ...`).
The server keeps the result as it is; the pack's profile appears in the dashboard's profile selector, and the host's page
names the pack (name, version, digest). The server does not read packs: a control's "what it checks" text is not there for
a pack's controls. At most eight packs are named by a result, each with a name, a version and its sha256 digest, and a
result of a pack's profile (an ID that starts with `x-`) has to name its pack. The pages count the results of one profile
together even when hosts ran different revisions of the pack: the digest of each scan tells them apart in its stored
document, not on the pages.

## Container images

A scan of an image archive (`vmsctl scan --image-tar app.tar --push ...`, [docs/images.md](images.md)) is stored as an
**image**: an asset named by its repository, with no host ID, whose scans each record the tag and the image ID. The dashboard
lists images apart from hosts (**Images**, once there is one, each with the tag, the ID and the last result), and the fleet's numbers (overview, trend, matrix, controls,
stale and silent-host alerts) are those of the hosts. `GET /api/v1/hosts?kind=image` lists the images; every host entry has
a `kind`, and a scan row of an image its `imageRef` and `imageDigest`. A token for CI is bound to a prefix
(`server token create --host 'ghcr.io/acme/*'`); a prefix ends with `/*` after an owner (so `ghcr.io/acme*` is refused: it would take `ghcr.io/acme-evil` too), only an
ingest token can have one, and a prefix token is for images (a host result under the prefix is refused; an agent speaks for one
host). Images are listed newest scan first (`?sort=recent`). A name is a host or an image, never both.

## Signing people in with your company's identity

The dashboard signs a person in with a read token. To let people in with the sign-in your company already has
(Google, Entra ID, Okta, Keycloak: OIDC or SAML), put a reverse proxy that does the sign-in in front of the server
and let it pass the request on with a read token of its own. vmsctl has no sign-in code of its own for this, on
purpose: a sign-in is the most attacked part of a web application ([ADR 0015](adr/0015-dashboard-sign-in.md)).

The server listens on a loopback address, behind the proxy:

```sh
vmsctl server run --db /var/lib/vmsctl/server.db --listen 127.0.0.1:8443 --plain-http --behind-proxy
vmsctl server token create --db /var/lib/vmsctl/server.db --scope api --name dashboard-proxy
```

An outline for nginx with [oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) (`/etc/nginx/vmsctl-token.conf`
holds `proxy_set_header Authorization "Bearer hlt_api_...";`, readable by root only and never shown to a browser):

```nginx
server {
    listen 443 ssl;
    server_name vmsctl.example.org;
    # ssl_certificate ...

    # The hosts push with their own ingest tokens: no sign-in for this one path.
    location = /api/v1/results {
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_pass http://127.0.0.1:8443;
    }
    location /oauth2/ {
        proxy_pass http://127.0.0.1:4180;
        proxy_set_header Host $host;
    }
    location = /oauth2/auth {
        internal;
        proxy_pass http://127.0.0.1:4180;
        proxy_set_header Content-Length "";
        proxy_pass_request_body off;
    }
    location / {
        auth_request /oauth2/auth;
        error_page 401 = /oauth2/sign_in;
        include /etc/nginx/vmsctl-token.conf;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_pass http://127.0.0.1:8443;
    }
}
```

What was tested is the server's side: a read token on every request makes the dashboard work without its sign-in
form, and the ingest path stays protected by its tokens. The proxy configuration is an outline of the usual settings of
your proxy: check it against its documentation. Things to know:

- Anyone who can reach the server's own address (another user of the machine) bypasses the sign-in: keep it on a loopback
  address, or on a host where only the proxy can reach it, and let nothing else listen next to it.
- The server's audit trail names the proxy's token, not the person; the proxy's access log has the person.
- Everyone who gets through the proxy can read everything: restrict who may sign in at the proxy (a group, a domain).
- They can also do whatever else the proxy's token may do. **A proxy that holds an `admin` token makes everyone it lets in an admin**,
  and every waiver they make or revoke is recorded as made by the proxy. Give the proxy an `api` token. For the admins, add an
  address behind the same sign-in that adds no token, where each signs in to the dashboard with a token of their own. The proxy
  has to pass the `Host` header on unchanged there (`proxy_set_header Host $http_host;`): a session may change something only from the server's own site.
- Rotate the proxy's token like any other: `server token create`, change the file, `server token revoke`.

## Reading results

Hosts may scan with different profiles (`--profile`, `essentials`, a policy pack), so every number of the dashboard is of
**one profile**: the overview, the host list, the matrix and the control list take `?profile=ID` and, without it, use the
profile that most hosts are scanned with (**a script that read these calls without `profile` before v0.19 now reads one profile: pass `?profile=all` for every profile added up, as before**). A host that has no result of the profile, only of others, is not counted in the numbers (a silent one is still counted as stale): the dashboard
says how many such hosts there are and marks them in the list. In the dashboard a selector in the menu picks the
profile (and remembers it) when there is more than one.

What the pages show of a host is **its latest result of the profile** ([ADR 0028](adr/0028-the-latest-result-of-each-profile.md)). One scan with
`--profile kisa-2026 --profile essentials` and a scan with each say the same; the profiles can have schedules of their own, and a scan with one leaves
the results of the others as they were. That holds for a host that [signs its results](#signed-results) too, also when two of its scans run at the same time. A result is compared with the host's previous one of the same profile. When a host is not
scanned with a profile any more, its last result of it stays, with its date, and is marked stale after 7 days (that of an [image](#container-images) never is): the profile is then not
the one the pages open with, unless there is no other, and the list of profiles on the overview says when it was last scanned. That result goes
when somebody deletes it: an admin can delete [the results of one profile](#deleting-the-results-of-one-profile) of a host.

A read token (`--scope api`) lets a script or CI ask the server what it knows:

```sh
vmsctl server token create --db server.db --name ci --scope api
curl --cacert tls.crt -H "Authorization: Bearer hlt_api_..." https://vmsctl.example.org:8443/api/v1/overview
```

| Request | Answer |
|---|---|
| `GET /api/v1/profiles` | The profiles that hosts have results of, with the number of hosts of each (`hosts`, images included), the one most hosts use (`default`: a host whose result of a profile is more than 7 days older than its latest scan does not count as using it, and images count only when no host has a result), and their titles; for each, `fleet` (on the hosts, not the images: hosts, hosts with a failing control, status counts, pass rate and `lastScanAt`, when the latest of the results came) and, for a built-in profile, its titles, how many controls it maps and how many the standard has (`standardControls`, for a profile that maps only some). Beside the profiles, `hosts` and `images` are how many of each the server has, whatever they were scanned with (since 1.3) |
| `GET /api/v1/trend` | The fleet over the last days, one point a day, oldest first: hosts, hosts with a failing control, counts and pass rate as of that day, and `worse` and `fixed`: the controls that got worse or were fixed in the scans received that day, each against its host's previous scan with the profile (`?days=30`, 1 to 90). It is computed from the scans that are stored, so `server prune` changes the days it covers, and is served again for 30 seconds |
| `GET /api/v1/overview` | Hosts, hosts with a failing control, stale hosts, counts, the failing controls ranked by severity times hosts with the `gain` in pass rate (percentage points) of fixing each, recent regressions and recent fixes (`?staleDays=7`). Since 1.3 also `failingHosts` for each of those controls (the first three hosts that fail it, the lowest pass rate first), `lowestHosts` (the twelve hosts with the lowest pass rate, each with its counts and, for a built-in profile, its counts by area, `areas`, with the controls this server's rules do not know under `other`) and `silentHosts` (the two stale hosts whose latest result is the least old) |
| `GET /api/v1/hosts` | The hosts with the counts and score of their latest result of the profile, and `latestScan`, `lastScanAt` and `stale`, which are of that result too (of the latest scan for a host that has none, `otherProfile`, and for `?profile=all`). Without `?profile=`, all of it is of the host's latest scan, as before: when that has no result of the default profile, there are no counts and no score and `otherProfile` is true, so name the profile to get its latest result, and the same stale hosts as the overview counts; `results` has the latest result of every profile, whichever is asked for: `profile`, `scan`, `receivedAt` and `stale` (`?q=`, `?status=failing\|stale`, `?sort=name\|score\|last`, `?limit=`, `?offset=`, `?format=csv`, `?kind=image` for the images, `?label=env%3Dprod` for the hosts with a label); each host also has its `os`, `labels` (what its latest result says, bounded), `agentOnline` and a `trend` of the pass rate of its latest scans with the profile (with `?profile=all`, of each scan alone, whichever profiles it had). The sheet (`?format=csv`) ends with `waived_on_server`: how many of the `WAIVED` are because of a [waiver kept by the server](#waivers-kept-by-the-server). With `?waivers=true` (since 1.2), each host has `serverWaivers` instead of the trend: the `profile` and `control` of each control of its `results`, of any profile, that such a waiver covers now, with the `waiver` (without `?profile=`, of its latest scan only); a page then has up to 2,000 hosts (`?limit=`), so that the hosts and their waivers are of one moment |
| `GET /api/v1/labels` | The labels of the hosts' latest results, each with how many hosts have it, those of the most hosts first and at most 200: what `?label=` can be (`?kind=image` for the images; since 1.3). The dashboard offers them as a filter of the host list |
| `GET /api/v1/controls`, `GET /api/v1/controls/PROFILE/ID` | Every control with the status counts of the latest results (and its `area`, for a built-in profile); one control with its hosts (each with its latest scan with the profile, `scanId`, and for a failing host `failingSince`, the first scan of the run of scans that fail it, and for a built-in control `failingChecks`, its checks that fail there), `checkFails` (on how many of the hosts that fail it each of its checks fails too, run with the control's own parameters; for a policy pack's control, whose checks the server does not know, every check that fails on those hosts), and what it checks and how to fix it; `GET /api/v1/controls/PROFILE/ID/info` is the last part alone (404 for a control the server has no rules for). The dashboard shows the fix of a built-in check from these, never from a host's result, so a host cannot change what the dashboard tells people to do ([ADR 0018](adr/0018-fix-text-comes-from-the-rules.md)); the titles and the severity of a built-in control are the server's too ([ADR 0022](adr/0022-built-in-titles-come-from-the-rules.md)) |
| `GET /api/v1/checks?ids=ID,ID` | The rules of built-in checks (what each looks at and how to fix it), up to 50 IDs; an ID the server has no rule for is left out. The dashboard shows these for a built-in check that a policy pack's control maps ([ADR 0021](adr/0021-built-in-checks-under-a-pack-control.md)) |
| `GET /api/v1/remediation?format=csv` | The fix order as a sheet: a row for each control that fails on a host, the controls in the order to fix them and each one's hosts longest failing first, with since when, the control's checks that fail on that host and how to fix them, from the server's rules (all the control's checks when none of the host's matches the control's own parameters; empty for a policy pack's control, whose checks the server does not know). `?lang=ko` for Korean, `?severity=` and `?area=` as on the page, which offers it |
| `GET /api/v1/matrix` | The latest status of every control on every host, hosts that fail most first (each control with its `area`, for a built-in profile; `?severity=high` and `?area=files` keep the columns of a severity or an area); with `?format=csv`, a sheet for a spreadsheet (a row per host, a column per control, `?lang=ko` for Korean column titles; the dashboard offers it on the matrix page) |
| `GET /api/v1/hosts/ID` | One host: its latest controls, and the history of its scans with the profile (all of them with `?profile=all`, or when it has none with it). `newestScan` is its latest scan, whichever profiles that has |
| `GET /api/v1/waivers` | The [waivers kept by the server](#waivers-kept-by-the-server), those in force first and the one that ends first at the top, and how many match (`total`): each with its host or image, profile, control, revision, reason, last day, who made it and when, its `state` (`active`, `stale`, `expired` or `revoked`), what the latest result says of the control (`hostStatus`) and whether the waiver covers it now (`applies`), whether it ends within 14 days (`ending`), the title and `severity` of the control, how many waivers were made with it and how many of those are in force (`batchSize`, `batchInForce`), and `waivable` where another waiver could take its place. `counts` has how many match in each state, and `ending`, whichever states are asked for (`?state=`: one or more of the states and `ending`, separated by commas; `?host=ID`, `?batch=`, `?limit=100`, 500 at most, `?offset=`) |
| `POST /api/v1/waivers`, `POST /api/v1/waivers/ID/revoke` | Makes and revokes such waivers, with an admin token: see [below](#waivers-kept-by-the-server) |
| `POST /api/v1/hosts/ID/profiles/delete` | Deletes [the results of one profile](#deleting-the-results-of-one-profile) of a host, with an admin token |
| `GET /api/v1/scans/ID` | A stored result, exactly as received; with `?format=csv`, the CSV report of `vmsctl scan --format csv` for a spreadsheet (the dashboard offers it in the history of a host) |
| `GET /api/v1/diff?old=ID&new=ID` | What changed between two scans, as `vmsctl diff` |

The statuses and counts of these answers are the server's verdict: a control that a host reported as `FAIL` or `MANUAL`
reads `WAIVED` here while a [waiver kept by the server](#waivers-kept-by-the-server) covers it. `GET /api/v1/scans/ID` always
returns the document the host sent, and `GET /api/v1/diff` compares two such documents.

**A report for an auditor.** `vmsctl report --server` makes the HTML report of `vmsctl report` from the latest result of
every host of the server, with a read token: one file that makes no network requests, to hand over or archive.

```sh
vmsctl report --server https://vmsctl.example.org:8443 --token-file read.token --profile kisa-2026 -o kisa-2026-q4.html
```

`--label env=prod` and `--kind image` choose the hosts as the dashboard's list does; `--profile` keeps that profile's
controls only, and leaves out the hosts that have no result of it. Without it, a host that sends its profiles in separate scans is in the
report once for each of them, with its latest result, as `web-01 (essentials)` and `web-01 (kisa-2026)`. The report's notes name what it
leaves out (a result that could not be read, the hosts without the profile) and the hosts that have sent no result for `--stale-days` (7). The
results are read on the machine that makes the report and checked there as result files are, with that vmsctl's rules
for fix text, titles and severity (ADR 0018, 0022); the server does no more than answer the read API. A fleet of more
than 2,000 matching hosts is refused (narrow it with `--label`), and so is a list that changes while it is read.

The report agrees with the dashboard (since 1.2): a control that a [waiver kept by the server](#waivers-kept-by-the-server) covers
is `WAIVED` in it. The server says which waivers are in force on each result, and the command applies them only where the result
says `FAIL` or `MANUAL`. Each is marked *Waived on the server*, with its ID, reason, last day, who made it and what the host
reported, so that nobody takes it for part of the result the host sent (and may have signed); a note at the top counts them.
`--no-server-waivers` leaves them out, for a report of what the hosts themselves reported. A server older than 1.2 does not say which waivers it keeps
(it keeps none): the command says so on standard error, and the report has what the hosts reported.

### Dashboard sessions

The dashboard exchanges a read token for a session once: `POST /api/v1/login` with
`{"token": "hlt_api_..."}` (content type `application/json`) sets the `hl_session` cookie
(`HttpOnly`, `SameSite=Strict`, and `Secure` over TLS), `POST /api/v1/logout` ends it, and
`GET /api/v1/session` says whether it is still good, which token it acts with (`name` and `scope`, which the login answers too) and
what that may do (`canScan`, `canWaive`, `canDelete`). A session ends after 8 hours without use or 24
hours in all, or when its token is revoked or expires; a token keeps at most 20 sessions. The cookie
authenticates `GET` requests and, for a token that may, asking for a scan, making or revoking waivers and deleting the results of a profile: those only with a JSON
body and an `Origin` that is the server's own site, so a page of another site cannot do it for you. Logins are limited to 10 a minute per address. Behind a TLS proxy
(`--plain-http --behind-proxy`) the server trusts `X-Forwarded-Proto` for the `Secure` attribute and
the last `X-Forwarded-For` address as the client: only turn it on when a proxy really sits in front.

The score is PASS ÷ (PASS + FAIL + ERROR + MANUAL): results that are not decided count against it, and
NOT_APPLICABLE and WAIVED are left out of the ratio and listed beside it. A host is stale when it has
not sent a result of the profile for `staleDays`.

## Waivers kept by the server

A waiver in a host's [`vmsctl.yaml`](configuration.md#waivers) is applied by the scan on that host. The server can keep
waivers of its own: they accept a finding for the whole team in one place, without changing a file on the host, and apply
at once ([ADR 0023](adr/0023-waivers-on-the-server.md)). They are managed in the dashboard or over the API with an `admin`
token, or on the server's machine:

```sh
vmsctl server host list --db server.db                     # the IDs of the hosts (and images)
vmsctl server waiver add --db server.db --host 4,7 --profile kisa-2026 --control U-01 \
  --reason "Accepted by the security team (SEC-142)" --expires 2027-03-31
vmsctl server waiver list --db server.db                   # those in force; --all adds the expired and revoked ones
vmsctl server waiver add --db server.db --replace 12 --expires 2027-06-30
vmsctl server waiver revoke --db server.db 12 --reason "Fixed in the new image"
```

**In the dashboard.** Sign in with an `admin` token (`vmsctl server token create --scope admin --name kim`; one for each person). Open a
control that is *Failed* or *Manual check* on a host's page and click *Waive on the server*, or do it on the control's page for several hosts at
once: you choose the hosts, and the waivers are made for all of them or for none. The *Waivers* page lists the waivers in force, those
ending within 14 days, those out of date (`stale`) and those that ended or were revoked. Waivers made together for one control are one entry: the control, the reason, who made them and the last day, with the hosts beside it. There you replace a waiver of a host (another last day or
reason, or the same for the profile revision the host scans with now), revoke it (also on the host's page), or revoke every waiver made with it. When a result, or a
waiver, changed since the page was loaded, the server refuses, nothing is saved, and the page asks you to reload and look again. Every
read token sees the page and where a *Waived* comes from (the host's file or the server, with the reason, the last day and who made it);
only an `admin` sees the buttons that change something, and the server checks each request. A waiver in force can also be written out as an entry
for [`vmsctl.yaml`](configuration.md#waivers), to copy.

![The Waivers page: the waivers in force, each with its control, reason, last day, who made it and its hosts](demo/dashboard-waivers.png)

**What a waiver covers.** One control of one host or image, that the host reported as `FAIL` or `MANUAL` in its latest
result of the profile, until the end of its last day (`--expires`, UTC, at most 366 days ahead). A reason is required: one line, at most
500 characters. It never covers `PASS`, `NOT_APPLICABLE` or `ERROR`, nor a control with a check that is `ERROR`, and a
control it covers reads `WAIVED`, never `PASS`. It is bound to the revision of the profile it was written for (for a
policy pack's profile, to its digest too): when a later result has another one, the control reads `FAIL` again and the waiver is
listed as `stale`, to be looked at and replaced or revoked. A waiver of an image covers every tag of that image name.

**Several hosts at once.** `--host 4,7` makes a waiver for each of them, all or none, with one batch ID; `waiver revoke
--batch ID` ends them together. A host added later is not covered.

**Changing one.** A waiver is never edited. `--replace ID` makes a new one with another last day or reason, for the
control and the host of the old one, and revokes the old one in the same step. To renew a waiver that has expired, replace it too.

**Over the API.** `POST /api/v1/waivers` makes one waiver or a batch, all or none, and `POST /api/v1/waivers/ID/revoke` revokes one:

```sh
vmsctl server token create --db server.db --name kim --scope admin    # a token for each admin: the waivers say who made them
curl --cacert tls.crt -H "Authorization: Bearer hlt_adm_..." -H "Content-Type: application/json" \
  -d '{"waivers": [{"host": 4, "profile": "kisa-2026", "control": "U-01", "revision": 3,
                    "reason": "Accepted by the security team (SEC-142)", "expires": "2027-03-31"}]}' \
  https://vmsctl.example.org:8443/api/v1/waivers
curl --cacert tls.crt -H "Authorization: Bearer hlt_adm_..." -H "Content-Type: application/json" \
  -d '{"reason": "Fixed in the new image"}' https://vmsctl.example.org:8443/api/v1/waivers/12/revoke
```

- Each entry of `waivers` has `host` (the ID of a host or an image), `profile`, `control`, `reason` and `expires`; or `replaces`, the ID of
  the waiver it takes the place of, with a new `reason`, `expires` or both.
- `revision` and, for a policy pack, `digest` are those of the profile in the result you looked at. When the host's latest result has
  another one, the request is refused: look at the control again. Without them the waiver is for the latest result, whatever it is.
- `"wholeBatch": true` in the body of a revocation revokes every waiver in force of the batch that waiver was made in.
- The answer has the `waivers` made (201, with their `batch`) or revoked (200), or an `error`: 400 for a request that is not right, 404 for
  a host or waiver that does not exist, 409 when it does not fit the latest result or the waivers there are, 413 when it is too
  large. A field the server does not know is refused, and so is a `null` `revision` or `digest`: neither may skip the comparison
  unnoticed.
- A request makes at most 5,000 waivers and has at most 4 MiB, and a token may send 60 a minute (`--rate`).

**What changes, and what does not.** The current pages (the overview, the hosts, the controls, the fix order, the matrix), their
sheets and `vmsctl report --server` follow a waiver at once, when it is made, revoked or over. A control it covers has two more fields in
`GET /api/v1/hosts/ID` and `GET /api/v1/controls/PROFILE/ID`: `hostStatus`, what the host reported, and `waiver`, with `source: "server"`, its ID, reason, last
day and who made it. A control waived by the host's own `vmsctl.yaml` has `waiver` with `source: "host"`, and a server waiver adds nothing
to it. A control that a waiver could be made for has `waivable`: the `revision` (and `digest`) to send with it. In `GET /api/v1/matrix`, `waivedOnServer` of
a host has the columns that read `WAIVED` because of the server. The past stays as it was: each scan of a host's history, and each regression or fix, is judged by the waivers in force when
the scan arrived, and each point of the trend by those of that moment. "Failing since" counts what the host reported. The stored
results (and their sheet, `GET /api/v1/scans/ID?format=csv`) never change, nothing is sent to a host, and `vmsctl scan` there still says `FAIL`.

**Trace.** Making and revoking a waiver are rows of the audit table with the digest of what the waiver says, the token (its ID and name) and
the address it came from, and
`vmsctl server verify` finds a waiver that was made, changed, removed or brought back by editing the database. Deleting a
host revokes its waivers, and so does a host that had sent no host ID and starts to send one. A waiver covers a host only while it has the name and
the host ID it had when the waiver was made.

## Running it

A service with systemd (`/etc/systemd/system/vmsctl-server.service`); the state directory is
created and owned by a temporary user:

```ini
[Unit]
Description=vmsctl server
After=network-online.target

[Service]
DynamicUser=yes
StateDirectory=vmsctl
# /usr/bin/vmsctl if you installed the .deb or .rpm package
ExecStart=/usr/local/bin/vmsctl server run --db /var/lib/vmsctl/server.db --listen :8443
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

On a stop (SIGTERM, as `systemctl stop` sends), the server lets the requests in progress finish, for up to 10 seconds,
and exits with 0. The agents' long polls end at once, so a stop with only agents connected is immediate; the agents poll
again and find the server once it runs again. A request still running after the 10 seconds is cut off, its handler gets
up to 5 seconds more to end, and the server then exits with an error. In a container, give the stop more than those 15
seconds (`docker stop -t 20`, or `stop_grace_period: 20s` in Compose): Docker kills the process after 10 by default.

Create tokens with `sudo systemd-run --pipe --property=DynamicUser=yes --property=StateDirectory=vmsctl
vmsctl server token create --db /var/lib/vmsctl/server.db ...`, or run the command as root. If
that made the database, give it to the server's user afterwards (`sudo chown --reference=/var/lib/vmsctl
/var/lib/vmsctl/server.db`): the server refuses a database that other users can read.

In a container (a binary that includes the dashboard, an empty `scratch` image, a volume for the data
owned by uid 65532):

```dockerfile
FROM scratch
COPY vmsctl /vmsctl
VOLUME /data
EXPOSE 8443
USER 65532:65532
ENTRYPOINT ["/vmsctl", "server", "run", "--db", "/data/vmsctl.db", "--listen", ":8443"]
```

**Backup and retention.** `vmsctl server backup FILE` writes a consistent copy while the server runs
(the file must not exist and is readable by you only); restoring one is [below](#restoring-a-backup). The server deletes scans older than `--retention` (400 days by default, `0` keeps everything)
once a day, and always keeps the latest scan of every host with each of its profiles; `vmsctl server prune --older-than 9600h`
does it once, and `vmsctl server stats` shows what the database holds. Upgrading is replacing the
binary: the schema migrates when the server starts. The upgrade from 1.1 to 1.2 reads every stored result once before
the server listens (60,000 results took 15 seconds on a laptop): it says on standard error that it is upgrading, and
one that is stopped goes on where it was at the next start. Back up before an upgrade, with the binary you replace
or the new one: `backup`, `stats`, `token list`, `host list`, `waiver list` and `verify` only read, and open the database
as it is, without migrating it, so a backup taken with the new binary keeps the old schema, which the
version you replace can still open. The commands that change the database (`token create` and `revoke`,
`waiver add` and `revoke`, `prune`, `host delete` (with `--profile` too) and `reset-key`) migrate it first, as the server does. Every server command that opens
the database, `run` included, refuses one that a newer vmsctl has migrated (exit 2) and leaves it as it is: to
go back to an earlier release, stop the server and restore the backup you took before the upgrade. Upgrade the
server before running a newer binary's commands that change the database: a server of an earlier release that is
still running on the database they migrated may refuse results.

**Size.** One SQLite file holds the fleet. With 2,000 hosts scanned daily for a week (14,000 results, about 850 MiB of JSON), each page of the dashboard answers in half a second or less on a laptop, with 5,000 waivers kept by the server too (v1.3; measure your own with `VMSCTL_LOAD_HOSTS=2000 VMSCTL_LOAD_WAIVERS=5000 go test ./internal/server -run TestLoadReadAPI -v` in a checkout). The sheet of the fix order takes longer, under one second. The time grows with the number of hosts; a longer history adds little (four weeks instead of one: the same for most pages, a control's page up to half again as long, the 30-day trend 0.1 to 0.3 seconds), except to the sheet of the fix order, which reads it (four weeks: under two seconds). For the trend, the server keeps in memory what the hosts reported in the scans of the days it shows, about 10 MiB for 2,000 hosts and four weeks and 128 MiB at most, and reads it in the background when it starts, in one to two seconds (more when the system has not read the file since it booted); a trend asked for before that takes as long ([ADR 0025](adr/0025-reported-statuses-in-memory.md)).

### Restoring a backup

Stop the server, put the copy at `--db` and give it to the server's user: a file that root copied
belongs to root, and the service above cannot open it (`permission denied`).

```sh
sudo systemctl stop vmsctl-server
sudo rm -f /var/lib/vmsctl/server.db-wal /var/lib/vmsctl/server.db-shm   # of the database you replace, if any are left
sudo install -m 600 backup.db /var/lib/vmsctl/server.db
sudo chown --reference=/var/lib/vmsctl /var/lib/vmsctl/server.db
sudo systemctl start vmsctl-server
```

On a new machine, make `/var/lib/vmsctl` first (`sudo install -d -m 700 /var/lib/vmsctl`), and bring `tls.crt` and `tls.key`
along, with the same owner: without them the server makes a new certificate, and the `--pin` of your hosts no longer fits.

The tokens are as they were when the backup was made: look at `vmsctl server token list`, and revoke again those you revoked since.

## What the server checks

- A valid token. An ingest token is bound to one host name (`--host`); the host ID in its first
  result is pinned, and a later result with another one is refused. `--any-host` makes a token that
  may speak for every host: an explicit choice.
- The result is well formed (the checks of `vmsctl report`), at most 2 MiB (`--max-result-bytes`),
  500 controls and 5000 checks, with printable identifiers and a start time close to the server's
  clock. A scan ID is stored once per host; a known host name never gets a second host ID.
- Each token may send 60 results a minute (`--rate`); requests with a bad token are throttled by address.
- Everything is recorded in an audit table whose rows chain a hash of the previous row.
  `vmsctl server verify` recomputes the chain and prints the last hash: keep it elsewhere to
  notice later changes.

## Signed results

A host can sign what it sends, so that a result is evidence of what that host's key said even if the
server that stores it is compromised later:

```sh
sudo install -d -m 755 /etc/vmsctl
sudo vmsctl key generate /etc/vmsctl/sign.key      # once per host; prints the fingerprint
sudo VMSCTL_TOKEN=hlt_ing_... vmsctl scan --push https://vmsctl.example.org:8443 \
  --sign-key /etc/vmsctl/sign.key
```

The server registers the key at the host's first signed result (trust on first use). To rule out that
a stolen token registers someone else's key first, bind the token to the host's public key when you
create it: `vmsctl server token create --name web-01 --host web-01 --key <public key>`; it then
accepts nothing but results signed with that key. From then on the server refuses that host's
results that are unsigned or signed with another key (a stolen token alone is no longer enough),
and the dashboard shows the host as signed with the key's fingerprint. `vmsctl server verify` also
checks every stored scan against what the hash-chained audit log recorded when it was received (the
digest of the document and the key it was signed with) and against its signature, so a result changed in
the database afterwards, a signature that was removed or replaced, controls or failing checks shown by the dashboard that
differ from the stored document, profile revisions, policy packs or marks of an `ERROR` check that differ from it, a scan ID, start time, version or image that differs from it,
a host whose last scan time, operating system, labels or kind are not those of its last result, a scan moved to another host, to another time or to another profile, a scan whose host does not exist, a scan that does not exist but is still listed as a result of a profile, a
value of a type the server never writes in a scan's row or its host's, and a scan with no ingest record are all
found. The first twenty IDs of each kind of problem are printed, and the rest is still checked. Four things are not compared with the document: the titles and severities of built-in controls and checks,
which come from the rules of the server that received the scan (those of a policy pack are compared); what a release from before a column existed left empty (the database says when the column was added, and the audit chain does not vouch for that); the operating system and the labels of a host whose last result was pruned,
which only happens after the server's clock was set back; and what the server itself keeps of a host (when it was first seen, its agent and its registered key). Nor does it list the results that are gone, except that a host whose last one was removed is found. The results a host sent before it had a host ID still match once it sends one; a result with another host ID does not. It
can run while the server does: results that arrive or are deleted meanwhile are no finding. On a restored backup, let it end before you start the
server on that file, which otherwise says that the database is locked. A host that signs does not go back in time: a signed result that does not start after the host's
latest scan with the same profile is refused (a captured result cannot be replayed once the original was pruned), while a retry
of a stored scan is still answered as before. A result with several profiles has to be newer in each of them. Two scans with different profiles may
overlap, and arrive in any order, as long as the later one to arrive did not start more than an hour before the other. A host whose clock ran ahead by a few minutes has to wait until real time catches up (the server accepts start times at most five minutes ahead), and a scan that was delayed behind a newer one of the same profile is not accepted any more. If a key was replaced on purpose (a re-installed machine), `vmsctl server host reset-key ID --key
<new public key>` replaces the registered one at once (without `--key` it is forgotten, and until the next
signed result registers a key unsigned results are accepted). A token bound to the old key (`--key`) keeps asking for it: issue a new token for the host. The key file is refused if other users can read it.

## What it does not protect

The server is a store, not an authority. Whoever controls its database can change what it shows, and
can also replace both a stored result and its signature and key together: keep a copy of the key
fingerprints (`vmsctl server host list`) and of the audit hash (`vmsctl server verify`) somewhere
else to notice that. A stolen token can submit results for the host it is bound to unless that host
signs; a host whose own key is stolen can sign anything.

## Notifications

The server can post an event to a webhook when a host gets worse or stops reporting:

```sh
echo -n "a long random secret" > webhook.secret && chmod 600 webhook.secret
VMSCTL_WEBHOOK_URL=https://hooks.example.com/services/XXX \
  vmsctl server run --webhook-secret-file webhook.secret --stale-after 72h
```

- `regression`: a result in which a control is FAIL or ERROR that was not FAIL or ERROR in the host's previous scan with the profile.
  It lists the controls (profile, ID, title, severity, old and new status), at most 20.
  A control that a [waiver kept by the server](#waivers-kept-by-the-server) covered when the result arrived is not one.
- `stale`: a host that has not reported, with any profile, for `--stale-after` (7 days by default), once for each of its
  latest scans.
- `waiver`: waivers kept by the server were made, revoked or are over (`action`: `created`, `revoked` or `expired`). What one action did
  is one event, however many waivers it is about: those made as one batch, those revoked together, and those of a batch that end on
  the same day. Replacing waivers is a `created` and a `revoked`. [The fields](#the-waiver-event) are below. The `text` line does not have the reason.

The body is JSON with a `text` line that Slack, Mattermost and Discord's Slack-compatible endpoint show as it
is (`--webhook-lang ko`, or `VMSCTL_LANG=ko`, writes that line in Korean). It carries control IDs and statuses, never evidence. With `--public-url https://vmsctl.example.org:8443` (the dashboard's address as people open it) an event also links to the host in the dashboard (the host list, or the image list, searched for its name; for waivers of several hosts, the control's page or the host list), in `url` and at the end of the `text` line, which chat services make a link. The dashboard is served at the root of that address. With `--webhook-secret-file` the body is signed:
`X-Hostlint-Signature-256: sha256=<hex HMAC-SHA256 of the body>`. The URL must be https (http only to a
loopback address); it is read from `--webhook-url` or `VMSCTL_WEBHOOK_URL` (prefer the variable: a
webhook URL is a secret, and it is never logged). Redirects are not followed.

Delivery is at least once: an event is retried every 30 seconds until the webhook answers 2xx, and nothing
that happened before the webhook was enabled is reported (hosts that are silent already included). An answer
of 4xx (other than 408 and 429) means the event is refused for good: it is logged and dropped, so it does not
hold back the rest. Every event has an `id`, also sent as `X-Hostlint-Delivery`, that is the same for every
delivery of it: use it to drop repeats. A control that the host's previous scan with the profile did not have (a new rule, or the first
scan with the profile) is not reported as a regression.

A line `background work panicked` in the server's log is a bug of vmsctl: please report it with its `at`, which names places
in vmsctl's code and nothing of your hosts. The server goes on without that work until it is due again. For `work=webhook` that is
30 seconds later, and while the line comes back, events can be held back. Only when the connection to the database was lost with it
does the server end, with an error that says so: with the unit above, systemd starts it again.

### The `waiver` event

```json
{
  "id": "waiver-created-2026-12-21T10:15:00.123456789Z-41", "event": "waiver", "action": "created",
  "text": "vmsctl: 120 waivers were made for U-01 (kisa-2026) on 120 hosts (web-001, web-002, web-003, ...), until 2027-03-31",
  "at": "2026-12-21T10:15:12.004518822Z", "host": "", "hostId": "", "total": 120,
  "waiver": {
    "batch": "3f9c2a7be1d04458", "profile": "kisa-2026", "control": "U-01", "revision": 3,
    "reason": "Accepted by the security team (SEC-142)", "expires": "2027-03-31",
    "createdAt": "2026-12-21T10:15:00.123456789Z", "createdBy": {"kind": "token", "id": 9, "name": "kim"}
  },
  "waivers": [
    {"id": 41, "asset": {"id": 4, "name": "web-001", "hostId": "8c1f...", "kind": "host"}},
    {"id": 42, "asset": {"id": 5, "name": "web-002", "hostId": "02ab...", "kind": "host"}}
  ]
}
```

- `total` is the number of waivers. `waivers` lists at most 100 of them; `GET /api/v1/waivers?batch=` has all of a batch.
- `waiver` has the fields that are the same in all of them, by the names of `GET /api/v1/waivers`, and each entry of `waivers` has the rest:
  always `id` and `asset`, and whatever differs, such as `control` or `revision`. An entry together with `waiver` is the whole waiver.
- `host` and `hostId` are set when all of them are of one host or image, and empty otherwise.
- For `expired`, `reopened` is on how many of them the control reads `FAIL` or `MANUAL` again because of that (left out when none). Those come first in
  `waivers`, with what it reads as their `status`.
- `id` is the same for every delivery of the event, and no other event has it. An event is delivered or refused as a whole. To drop repeats per waiver,
  use `action` with the `id` of the entry: each waiver is made once, and revoked or expired at most once.

## Hosts

```sh
vmsctl server host list   --db server.db
vmsctl server host delete --db server.db 4 --yes
```

A known host name never gets a second host ID: a machine that was re-installed (its host ID changed) is
refused, and the answer says so. Delete the old host (and everything received from it, so make a
backup first) and the machine can start again under the same name. Deletions are audited, and the host's
[waivers](#waivers-kept-by-the-server) are revoked: they do not pass to the new host. The number a host
is listed with is never given to another host, and the number of a stored result (`GET /api/v1/scans/ID`) never to
another result, not even after the host is deleted. Only restoring a backup, such as the one from before an upgrade,
undoes that: the numbers given out since the backup was made can be given out again, and a saved link or a script that
has one may then mean another host or result.

### Deleting the results of one profile

A host that is not scanned with a profile any more keeps its last result of it, and keeps counting in the numbers of that profile. An admin
can delete what the host reported of it, and leave the rest of the host as it is ([ADR 0028](adr/0028-the-latest-result-of-each-profile.md)):

- **In the dashboard**, on the host's page: *More about it* lists the results by profile, with *Delete its results* beside each one that the
  host's latest scan was not made with. It says what goes, and asks once more.
- **Over the API**, with an `admin` token: `POST /api/v1/hosts/ID/profiles/delete` with `{"profile": "essentials"}`. The answer says how many
  `scans` were deleted, how many were `kept` for their other profiles, and how many `waivers` were revoked.
- **On the server's machine:** `vmsctl server host delete --db server.db 4 --profile essentials --yes`.

It cannot be undone, so make a backup first. What happens:

- A profile of the host's **latest scan is refused** (409 over the API): the next scan would bring it back. Change the schedule first and let the
  host scan once without it. The server cannot see a schedule: a profile that is scanned on one of its own can be deleted between two scans, and is back with
  the next, without its history and its waivers. The dashboard warns when the last result is less than 7 days old.
- A scan with this profile only is deleted. **A scan with other profiles too is kept**: its document is as the host sent it, and may have
  signed it, so it is not cut. It does not count for the deleted profile any more, in any page, sheet, trend or webhook event, but
  `GET /api/v1/scans/ID`, its CSV and the comparison of two scans still have everything that is in the document. To be rid of the document as
  well, prune it (`server prune`; the latest scan of each remaining profile always stays) or delete the host.
- The [waivers](#waivers-kept-by-the-server) of the profile on this host are revoked.
- The audit table says who did it, and until when results were deleted. No result of the profile that the host started before that is accepted again,
  signed or not. A later one is: the host starts to have the profile anew.
- `vmsctl server verify` reads the deletion in the audit table, and goes on finding every other difference between a kept document and what is shown of it.

## Tokens

```sh
vmsctl server token list   --db server.db
vmsctl server token revoke --db server.db 3
vmsctl server token create --db server.db --name ci --any-host --expires-in 2160h
vmsctl server token create --db server.db --name ops --scope operator --any-host   # reads, and asks agents for scans
vmsctl server token create --db server.db --name kim --scope admin                 # what an operator may, makes and revokes waivers, and deletes the results of a profile
```

| Scope | Sends results | Reads | Asks agents for scans | Makes and revokes [waivers](#waivers-kept-by-the-server) | Deletes [the results of one profile](#deleting-the-results-of-one-profile) |
|---|---|---|---|---|---|
| `ingest` | yes | | | | |
| `api` | | yes | | | |
| `operator` | | yes | yes | | |
| `admin` | | yes | yes | yes | yes |

Give each admin a token of their own: a waiver and the audit table name the token that made the change, and a token that several
people share, or that a [proxy](#signing-people-in-with-your-companys-identity) adds for everyone, does not say who it was. Tokens, hosts
and pruning are managed on the server's machine only: no token can make another token or delete a whole host.
