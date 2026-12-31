<!-- translated from README.md @ 482dca5b -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img alt="vmsctl" src="docs/brand/logo-light.svg" width="360">
  </picture>
</p>

<h3 align="center">리눅스 서버가 얼마나 안전하게 설정되어 있는지, 모든 판정의 근거와 함께 알려 줍니다.</h3>

<p align="center">
  <a href="https://github.com/with-developer/vmsctl/releases/latest"><img alt="최신 릴리스" src="https://img.shields.io/github/v/release/with-developer/vmsctl?label=release&color=4a5bd4"></a>
  <a href="https://github.com/with-developer/vmsctl/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/with-developer/vmsctl/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://pkg.go.dev/github.com/with-developer/vmsctl/cmd/vmsctl"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/with-developer/vmsctl/cmd/vmsctl.svg"></a>
  <a href="LICENSE"><img alt="라이선스: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>

<p align="center">
  <a href="https://with-developer.github.io/vmsctl/demo/"><b>라이브 데모</b></a> ·
  <a href="#30초-만에-써-보기">써 보기</a> ·
  <a href="docs/README.ko.md">문서</a> ·
  <a href="docs/compatibility.ko.md">호환성</a> ·
  <a href="README.md">English</a>
</p>

vmsctl은 리눅스 서버의 보안 설정을 읽어서 점검 기준의 항목마다 결과를 냅니다. 기준은 **주요정보통신기반시설 기술적 취약점 분석·평가
가이드**(KISA, Unix 편), 미국 **DISA STIG**(Ubuntu 22.04, RHEL 9), 대부분의 가이드가 공통으로 요구하는 **essentials**, 그리고 직접 만든 정책입니다.
바이너리 하나로 읽기만 하고, 판단하지 못한 것을 PASS로 추측하지 않습니다. 여러 서버의 결과는 중앙 서버가 모아 대시보드로 보여 줍니다.

![vmsctl 대시보드 둘러보기: 통과율과 먼저 고칠 것이 나오는 개요, ‘조치 시작’ 버튼, 다음 항목으로 넘어가는 조치 순서와 항목마다 실패한 호스트, 그 호스트의 근거와 지난 스캔 이후 바뀐 것, 매트릭스와 한 영역만 거른 매트릭스, 하나를 펼친 예외 목록, 한국어 개요](docs/demo/dashboard-tour.gif)

## 30초 만에 써 보기

```sh
curl -fsSLO https://raw.githubusercontent.com/with-developer/vmsctl/v1.13.0/install.sh
sudo sh install.sh -v v1.13.0     # 체크섬을, cosign이 있으면 서명까지 확인합니다
sudo vmsctl scan                 # KISA 가이드 기준 점검: 실패마다 근거와 조치 방법
vmsctl server demo               # 가상의 서버들로 대시보드 띄우기: 출력된 주소를 여세요
```

서버가 없다면 브라우저에서 [라이브 데모](https://with-developer.github.io/vmsctl/demo/)를 여세요.

## 왜 vmsctl인가

<table>
<tr>
<td width="50%" valign="top">

**🔎 판정만이 아니라 근거까지**<br>
값, 그 값이 나온 파일과 줄, 직접 설정한 값인지 기본값인지까지 보여 줍니다. 실패한 점검에는 조치 방법이 한국어로도 붙습니다.

</td>
<td width="50%" valign="top">

**🚫 PASS를 추측하지 않습니다**<br>
판단하지 못한 것은 `ERROR`나 `MANUAL`로 알립니다. 설정은 해당 프로그램이 읽는 방식 그대로 읽습니다. PAM은 libpam처럼,
`login.defs`는 shadow-utils처럼, 셸 파일은 bash처럼 해석합니다.

</td>
</tr>
<tr>
<td valign="top">

**🔒 읽기만 하는 바이너리 하나**<br>
규칙은 스크립트가 아니라 데이터입니다. 점검은 서버를 바꾸지 않고, 결과를 보내라고 하지 않는 한 아무 데도 접속하지 않으며, 비밀 정보는
결과에 나오지 않습니다.

</td>
<td valign="top">

**📦 서버, 디스크, 이미지**<br>
실행 중인 시스템, 다른 곳에 마운트한 루트 파일 시스템, `docker save`로 만든 컨테이너 이미지까지 점검합니다. 무엇도 마운트하거나
실행하지 않습니다.

</td>
</tr>
<tr>
<td valign="top">

**🖥️ 여러 서버를 위한 대시보드**<br>
호스트가 결과를 보내기만 하고 중앙 서버는 호스트에 접속하지 않습니다. 먼저 고칠 것, 추이, 나빠진 항목, 모든 호스트의 모든 점검 항목을
한 장에 보여 주는 매트릭스, 서명된 결과를 제공합니다.

</td>
<td valign="top">

**⚙️ 파이프라인에 바로**<br>
스키마가 있는 JSON, SARIF, JUnit, Markdown, CSV, 정한 심각도를 따르는 종료 코드, [GitHub Action](docs/ci.ko.md)을 지원합니다.

</td>
</tr>
</table>

## 점검 기준

| 기준 | 점검 항목 | vmsctl이 판정하는 범위 |
|---|---|---|
| [주요정보통신기반시설 기술적 취약점 분석·평가 가이드](docs/kisa.ko.md) 2026년판(Unix) | 67개(U-01~U-67) | 39개는 완전히, 17개는 일부, 11개는 사람이 판단할 항목으로 검토할 사실을 보여 줌 |
| [DISA STIG Ubuntu 22.04](docs/stig.ko.md)(V2R10) | 191개 중 76개 | 점검으로 판정할 수 있는 항목. 나머지는 사람이나 다른 도구의 몫 |
| [DISA STIG RHEL 9](docs/stig.ko.md#rhel-9)(V2R10), Rocky Linux 9와 AlmaLinux 9 포함 | 445개 중 400개 | 지금까지 vmsctl이 판정할 수 있는 항목. 나머지는 아직 점검하지 않음 |
| `essentials`: 대부분의 보안 가이드가 공통으로 요구하는 것 | 32개(ES-01~ES-32) | 대부분 완전히. 몇 개는 사람이 검토할 것(관리자 그룹, set-ID 프로그램, 방화벽 규칙)도 함께 보여 줌 |
| 직접 만든 정책: [정책 팩](docs/packs.ko.md) | 직접 정함 | 같은 YAML 점검, `vmsctl pack test`로 시험 |

이 기준들은 점검 234개로 판정하며, 점검마다 [규칙 목록](docs/rules.ko.md)에 설명이 있습니다. 제목과 설명은 vmsctl이 직접 썼고,
프로파일은 점검 항목 ID만 참조합니다.

## 점검 결과는 이렇게 보입니다

![터미널 애니메이션: vmsctl scan이 실패한 점검 항목을 근거와 함께 나열](docs/demo/scan.gif)

```text
$ sudo vmsctl scan
vmsctl v1.13.0 · kisa-2026 · web-01 (Debian GNU/Linux 12 (bookworm))

✗ FAIL   U-01   Restrict direct remote root login [high]
    ✗ ssh.permit-root-login — SSH does not allow direct root login
        "yes" (explicit); expected one of [no]  /etc/ssh/sshd_config:33
? MANUAL U-07   Remove unneeded accounts [low]
    ? accounts.review-login-accounts — Review accounts that can log in
        root (uid 0, /bin/bash)
✗ FAIL   U-18   Ownership and permissions of /etc/shadow [high]
    ✗ files.shadow-perms — /etc/shadow is owned by root and readable by root only
        /etc/shadow: root:shadow 0640 — mode 0640 exceeds 0400
✗ FAIL   U-52   Telnet is off [medium]
    ✗ services.no-telnet — Telnet is not started
        telnet (inetd, /usr/sbin/telnetd) at /etc/inetd.conf:42
...

kisa-2026: 67 controls — 10 FAIL, 11 MANUAL, 29 PASS, 17 NOT_APPLICABLE
```

Debian 12 컨테이너에 `PermitRootLogin yes`와 inetd telnet 서비스를 넣고 점검한 결과를 줄인 것입니다. `--lang ko`(또는
`VMSCTL_LANG=ko`)를 주면 점검 항목과 점검의 제목이 한국어로 나옵니다.

## 대시보드

| 전체 현황과 먼저 고칠 것 | 호스트 하나: 점검 항목 목록과 나란히 보는 근거·조치 방법 |
|---|---|
| ![개요: 통과율 53%와 상위 3개를 고쳤을 때의 56%, 상태별 결과, 먼저 고칠 항목마다 실패한 호스트 수와 고치면 오르는 통과율, 최근 바뀐 것](docs/demo/dashboard-overview.png) | ![호스트: 점검 항목 목록과 고른 항목의 근거, 조치 방법](docs/demo/dashboard-host.png) |
| **모든 호스트의 모든 점검 항목** | **조치 순서: 항목마다 고칠 호스트와 조치 방법(CSV로도)** |
| ![매트릭스: 호스트가 행, 점검 항목이 열이고 영역별로 구분](docs/demo/dashboard-matrix.png) | ![조치 순서: 고치면 오르는 통과율과 함께 나오는 실패 항목, 고른 항목의 호스트와 조치 방법](docs/demo/dashboard-fix.png) |
| **받아들이기로 한 실패: 복사해 쓰는 `vmsctl.yaml` 예외 항목** | **팀 전체에 적용할 때: 서버에 등록하는 예외** |
| ![호스트에서 실패한 점검 항목의 근거, 조치 방법, 복사할 예외 항목](docs/demo/dashboard-waiver.png) | ![예외: 확인이 필요한 예외 2건 아래에 적용 중인 예외가 한 줄씩 이유, 호스트, 남은 날과 함께 나오고, 하나는 호스트 3대까지 펼친 모습](docs/demo/dashboard-waivers.png) |
| **CI가 점검한 이미지: 이미지마다 이력 하나, 빌드마다 태그** | |
| ![이미지 목록: 최신 태그, 통과율, 추이](docs/demo/dashboard-images.png) | |

화면의 *실패*는 명령줄의 `FAIL`과 같은 결과이고, 다른 상태도 이름만 다릅니다. 한국어와 영어, 밝은 화면과 어두운 화면, 휴대폰
화면을 지원합니다. 호스트끼리 비교할 수 있고, 호스트의 에이전트는 요청을 받으면 점검합니다(에이전트가 바깥으로 연결합니다). 동작 방식: [docs/fleet.ko.md](docs/fleet.ko.md).

## 설치

| 방법 | |
|---|---|
| `install.sh` | 위의 방법. 리눅스 amd64와 arm64. SHA-256을, `cosign`(v2.4.2 이상)이 있으면 Sigstore 서명까지 확인합니다 |
| `.deb`, `.rpm` | 모든 [릴리스](https://github.com/with-developer/vmsctl/releases)에 SBOM, 빌드 출처 증명(`gh attestation verify FILE -R with-developer/vmsctl`)과 함께 있습니다 |
| 컨테이너 | `docker run --rm -v /:/host:ro ghcr.io/with-developer/vmsctl:1.13.0 scan --root /host` ([docs/container.ko.md](docs/container.ko.md)) |
| Go | `go install github.com/with-developer/vmsctl/cmd/vmsctl@latest` (Go 1.26 이상. 이렇게 만든 바이너리의 서버에는 대시보드가 없습니다) |

지원하는 시스템: Ubuntu 22.04·24.04·26.04, Debian 12·13, RHEL 호환 9·10(Rocky Linux, AlmaLinux), Amazon Linux 2023.
모두 CI에서 기본 설치 상태와 보안 설정을 마친 상태로 점검합니다(CentOS/RHEL 7도 점검하지만 가능한 범위에서만 지원). 그 밖의 버전도
점검은 하되, 시험하지 않은 버전이라는 안내가 결과에 붙습니다.
root로 실행하세요. root가 아니면 `/etc/shadow`처럼 보호된 파일이 필요한 점검은 `ERROR`가 됩니다.

## 자주 쓰는 명령

```sh
sudo vmsctl scan --profile essentials --format json --output web-01.json   # 다른 기준으로, JSON으로
sudo vmsctl scan --root /mnt/image                                         # 마운트한 디스크나 스냅샷
docker save app:1.4 -o app.tar && vmsctl scan --image-tar app.tar --fail-on high   # CI에서 컨테이너 이미지
vmsctl explain U-02 --lang ko                     # 점검 항목이 무엇을 보고 어떻게 고치는지, 한국어로
vmsctl diff before.json after.json                # 무엇이 나빠지고 무엇이 고쳐졌는지
vmsctl report results/*.json -o report.html       # 여러 호스트를 담은 오프라인 HTML 보고서 하나
vmsctl server run --db /var/lib/vmsctl/server.db --listen :8443   # 중앙 서버(docs/fleet.ko.md)
sudo VMSCTL_TOKEN=hlt_ing_... vmsctl scan --push https://vmsctl.example.org:8443 --pin sha256/...   # 호스트가 결과를 보냄
```

`--pin`에는 중앙 서버가 자체 서명 인증서를 만들 때 출력한 핀 값을 넣습니다. 공인 인증 기관의 인증서를 쓰는 서버라면 빼도 됩니다.
모든 플래그는 `vmsctl help scan`과 [명령 설명서](https://pkg.go.dev/github.com/with-developer/vmsctl/cmd/vmsctl)(영어)에 있고, 기준값 조정과 받아들이기로 한 결과(예외 처리)는
[`vmsctl.yaml`](docs/configuration.ko.md)에 적습니다.

| 결과 | 뜻 |
|---|---|
| `PASS` | 충족하며, 근거가 그 이유를 보여 줌 |
| `FAIL` | 충족하지 않으며, 근거가 무엇이 실패했는지 보여 줌 |
| `MANUAL` | 사람이 판단해야 하며, 검토할 사실을 보여 줌 |
| `NOT_APPLICABLE` | 해당하지 않음(예: 그 서비스가 설치되지 않음) |
| `ERROR` | 믿을 만하게 판단하지 못함. 이유를 보여 줌 |
| `WAIVED` | 누군가 이유와 기한을 적고 받아들인 `FAIL`이나 `MANUAL`. 원래 결과는 그대로 남음 |

종료 코드: `--fail-on`으로 정한 심각도 이상의 점검 항목 중 `FAIL`이나 `ERROR`가 없으면 0, 있으면 1, 사용법 오류나 점검을 실행하지
못하면 2, 중단되면 130.

## 원칙

1. **관찰만 합니다.** 점검하는 서버를 바꾸는 코드는 없습니다([ADR 0004](docs/adr/0004-observation-only.md)).
2. **비밀 정보는 서버 밖으로 나가지 않습니다.** 비밀번호 해시, 키, 토큰은 결과, 로그, 오류 어디에도 나오지 않습니다.
3. **PASS를 잘못 내지 않습니다**([ADR 0006](docs/adr/0006-rule-format-evaluation-results.md)).
4. **내용은 직접 씁니다.** 기준은 점검 항목 ID로만 참조합니다.
5. **설치와 실행이 지루할 만큼 단순합니다.**

모든 수집기는 실제 배포판에서 가져온 파일로 시험하고, 지원하는 배포판은 모두 CI에서 점검하며, 신뢰할 수 없는 입력을 읽는 파서는 매주
무작위 입력으로 시험(퍼징)합니다.

Lynis, OpenSCAP, Wazuh와 어떻게 다르고 언제 그 도구를 고르면 좋은지: [docs/comparison.ko.md](docs/comparison.ko.md).

## 호환성

vmsctl 1.x는 명령, 플래그, 종료 코드, JSON 결과 형식, `vmsctl.yaml`, 정책 팩 형식, 서버 API(`/api/v1`), 점검과 점검 항목의 ID를 유지합니다.
새 점검이 PASS를 FAIL로 바꿀 수는 있습니다. 그것이 릴리스가 하는 일이고, 릴리스 노트에 적습니다. 자세한 내용:
[docs/compatibility.ko.md](docs/compatibility.ko.md). hostlint에서 옮겨 온다면: [docs/migrating-from-hostlint.ko.md](docs/migrating-from-hostlint.ko.md).

## 라이선스

[Apache-2.0](LICENSE)
