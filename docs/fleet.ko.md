<!-- translated from docs/fleet.md @ 76e8333 -->
# 서버로 모아 보기

> 설계는 [ADR 0010](adr/0010-fleet-server-and-dashboard.md)에 있습니다. 호스트가 결과를 보내고, 서버가 저장해 두었다가 조회
> 요청에 답하며 대시보드도 제공합니다. 1.x 동안 바뀌지 않는 것(`/api/v1` API, 에이전트와 서버가 주고받는 방식, 토큰)은
> [호환성 약속](compatibility.ko.md#서버-api)에 있습니다.

호스트가 스스로 스캔하고 결과를 서버로 **보냅니다(push)**. 서버가 호스트에 접속하는 일은 없습니다. 서버는
호스트가 스캔하게 만들 수도, 호스트에서 무언가를 실행하거나 읽을 수도 없습니다.

## 대시보드

대시보드를 넣어 빌드한 바이너리라면 `vmsctl server run`이 열어 둔 주소에서 웹 대시보드가 열립니다. 릴리스
바이너리에는 대시보드가 들어 있고, 소스에서 빌드할 때는 `make build-web`(Node 22)을 씁니다. `go install`로
설치한 바이너리에는 API만 있고, `/`에 접속하면 그렇게 안내합니다. 조회 토큰(`vmsctl server token create
--scope api`, 서버와 같은 `--db`로 만든 것)으로 로그인하면 다음을 볼 수 있습니다. `--scope operator`나 `admin` 토큰으로는 할 수 있는
일이 더 많고, 호스트가 결과를 보낼 때 쓰는 토큰으로는 로그인할 수 없습니다.

- **개요**: 통과율과 상태별 결과 수, 실패한 점검 항목이 있는 호스트 수와 보고를 멈춘 호스트 수(누르면 해당 호스트 목록), 통과율 추이(누르면
  7·30·90일 그래프가 열리고, 악화되거나 해결된 항목이 있는 날에 표시), 먼저 고칠 점검 항목과 실패한 호스트, 고치면 오르는 통과율, 최근에
  악화되거나 해결된 항목과 보고가 끊긴 호스트, 통과율이 낮은 호스트 12대의 영역별 결과. 호스트를 여러 기준으로 점검하면 기준별 통과율도
  나오고, 기준을 누르면 예외를 뺀 모든 화면이 그 기준의 숫자로 바뀝니다
- **호스트 목록**: 이름 검색, 필터(실패가 있는 호스트, 결과가 오래된 호스트, 레이블), 정렬, CSV 내보내기. 호스트·점검 항목·이미지 목록과 매트릭스는 필터가 주소에 들어가므로 걸러 놓은 목록을
  링크로 공유할 수 있고, 항목을 열었다가 브라우저의 뒤로 가기나 상세 페이지의 "← 호스트"·"← 점검 항목"·"← 이미지" 링크로 돌아가도
  같은 목록이 나옵니다. 호스트마다 운영체제, 레이블, 통과율과 최근 스캔의 추이선, 실패·오류 수, 마지막 결과가 온 때, 에이전트
  연결 여부가 함께 나옵니다.
- **이미지**: 스캔해 보낸 컨테이너 이미지. 이미지마다 호스트와 같은 상세 화면이 있습니다
- **조치 순서**(점검 항목 메뉴의 탭): 실패한 점검 항목을 고칠 순서대로, 고치면 오르는 통과율과 함께 보여 줍니다. 항목을 고르면 옆에 실패한 호스트(오래 실패한 순서, 호스트마다 실패한 하위 점검과 근거)와
  조치 방법(실패한 호스트가 많은 하위 점검부터)이 나란히 나오고, 버튼으로 다음 항목으로 넘어갑니다. 전체 조치 계획은 점검 항목·호스트마다 한 줄씩 CSV로 내보낼 수 있습니다
- **점검 항목 목록**: 실패한 호스트가 많은 순서나 ID 순서로 정렬하고, 실패·오류·심각도·기준의 영역으로 거릅니다. 점검 항목을 열면 상태별 호스트와 조치 방법이 나란히 나오고,
  무엇을 점검하는지와 왜 중요한지도 볼 수 있습니다
- **매트릭스**(점검 항목 메뉴의 탭): 모든 호스트의 모든 점검 항목을 한 표로 보여 주고, 영역이 시작되는 곳을 표시합니다. 심각도와 영역으로 열을 거를 수 있고 CSV도 그대로 내보냅니다
- **호스트 상세**: 실패한 것부터 놓인 점검 항목 목록(상태와 영역(계정·파일·디렉터리·서비스·패치·로그 관리)으로 거르기)과, 그 옆에 고른 항목의 지난 스캔 상태,
  점검마다 확인한 근거, 조치 방법. 직전 스캔 이후 악화되거나 해결된 점검 항목(누르면 그 항목이 열림), 스캔 이력, 어떤 스캔이든 직전
  스캔과의 비교, 다른 호스트(같은 이미지로 만든 서버 등)와의 비교. 연 항목이 주소에 남으므로 특정 호스트의 특정 항목을 링크로 공유할 수 있습니다
- **예외**: [서버에 등록한 예외](#서버에-등록하는-예외)를 적용 중, 14일 안에 종료, 다시 확인 필요, 종료·취소로 나누어 보여 줍니다. `admin` 토큰으로
  로그인하면 예외를 등록하고, 교체하고, 취소할 수 있습니다

화면에 나오는 상태 이름 *실패*, *오류*, *수동 확인*, *예외*, *통과*, *해당 없음*은 명령줄과 API, 내보낸 파일의 `FAIL`, `ERROR`, `MANUAL`, `WAIVED`,
`PASS`, `NOT_APPLICABLE`과 같은 것입니다.

한국어와 영어로 볼 수 있고 시스템의 라이트/다크 테마를 따릅니다. 호스트가 보낸 내용은 모두 텍스트로만
표시합니다.

## 호스트 없이 둘러보기

```sh
vmsctl server demo
```

이 명령은 `127.0.0.1:8443`에 가상의 호스트 12대를 담은 서버를 띄우고, 로그인에 쓸 조회 토큰을 출력합니다. 호스트마다
2주치 스캔이 있고, 결과는 실제 점검 항목으로 만들었습니다(모든 호스트에 KISA, 일부 호스트에 에센셜, Ubuntu 22.04,
Rocky Linux 9, AlmaLinux 9 호스트에 STIG). 데이터는 메모리에만 있어서 명령을 끝내면 사라집니다. 대시보드가 들어 있는 바이너리(릴리스
바이너리 또는 `make build-web`)가 필요합니다.

## 빠른 시작

서버 머신에서:

```sh
# root로 실행합니다. 데이터베이스와 서버가 만드는 인증서가 이 디렉터리에 저장됩니다.
install -d -m 0700 /var/lib/vmsctl

# 호스트마다 토큰 하나. 한 번만 보여 주고 해시만 저장합니다. --host에는 그 호스트에서 hostname이 출력하는 이름을 넣습니다.
vmsctl server token create --db /var/lib/vmsctl/server.db --name web-01 --host web-01

vmsctl server run --db /var/lib/vmsctl/server.db --listen :8443
# listening on https://[::]:8443
# certificate pin: sha256/JSofaoL4gyTKBhYAk1QjTRDCC93WqgtDa3AKhMzYk2U=
```

모든 `vmsctl server` 명령에 같은 `--db`를 지정하세요. 지정하지 않으면 현재 디렉터리의 `vmsctl-server.db`를 쓰므로,
거기서 만든 토큰은 다른 `--db`로 실행 중인 서버에서 통하지 않습니다. 데이터베이스를 새로 만드는 명령은 `server run`과
`server token create`뿐이며, 새로 만들면 전체 경로와 함께 알려 줍니다. 다른 명령은 없는 데이터베이스와 빈 파일을
거부합니다. 다른 내용이 든 파일(예: 다른 애플리케이션의 SQLite 데이터베이스)에는 어떤 명령도 vmsctl 테이블을 만들지
않습니다. 그런 파일은 건드리지 않고 거부합니다(종료 코드 2).

`--tls-cert`와 `--tls-key`를 주지 않으면 서버가 데이터베이스 옆에 자체 서명 인증서를 만들고 공개 키의 핀을
출력합니다. 평문 HTTP는 루프백 주소에서만 쓸 수 있습니다. 앞에 TLS 프록시가 있다면
`--plain-http --behind-proxy`로 쓸 수 있습니다.

각 호스트에서는 스캔과 전송을 한 번에 실행합니다.

```sh
sudo VMSCTL_TOKEN=hlt_ing_... vmsctl scan \
  --push https://vmsctl.example.org:8443 --pin sha256/JSofaoL4gyTKBhYAk1QjTRDCC93WqgtDa3AKhMzYk2U=
```

스캔이 먼저 돌고 평소처럼 보고서가 출력되며(`--format`, `--output`, `--fail-on`도 그대로 동작합니다), 그다음에
결과를 보냅니다. 결과를 보내지 못하면 오류(종료 코드 2)입니다. 토큰이 없으면 스캔을 시작하기 전에 알려 줍니다.
앞서 저장해 둔 결과를 보내려면 이렇게 합니다.

```sh
VMSCTL_TOKEN=hlt_ing_... vmsctl push result.json \
  --server https://vmsctl.example.org:8443 --pin sha256/JSofaoL4gyTKBhYAk1QjTRDCC93WqgtDa3AKhMzYk2U=
```

토큰은 `VMSCTL_TOKEN`이나 `--token-file`로 넘기고, 명령줄에는 쓰지 않습니다. 공인 CA가 발급한 인증서를 쓴다면
`--pin`은 생략합니다. 이 두 단계를 cron이나 systemd 타이머로 주기적으로 실행하세요. 서버가 이미 가지고 있는
결과를 다시 보내도 오류가 아닙니다.

## 예약 스캔

서버가 스캔을 시작하는 일은 없습니다. 호스트가 일정에 따라 스스로 스캔하고 결과를 보냅니다. systemd 타이머로
설정하려면 `/etc/systemd/system/vmsctl-scan.service`와 `.timer`를 만듭니다.

```ini
# vmsctl-scan.service
[Unit]
Description=vmsctl scan, sent to the fleet server
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
# .deb 또는 .rpm 패키지로 설치했다면 /usr/bin/vmsctl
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
sudo install -m 600 /dev/null /etc/vmsctl/token      # 그런 다음 토큰을 넣습니다
sudo vmsctl key generate /etc/vmsctl/signing-key   # 공개 키를 출력합니다. `server token create --key`로 토큰에 묶으세요
sudo systemctl enable --now vmsctl-scan.timer
```

`RandomizedDelaySec`는 여러 호스트의 실행 시각을 두 시간 안에 흩어 놓습니다(서버는 토큰 하나가 결과를 보내는
속도를 제한합니다). `Persistent`는 호스트가 꺼져 있어서 놓친 스캔을 켜지는 대로 실행합니다. `--fail-on none`은
실패한 점검 항목 때문에 유닛이 실패 상태로 표시되지 않게 합니다. 유닛이 실패했다면 스캔이나 전송 자체가 동작하지
않았다는 뜻이므로 알림을 걸어 둘 만합니다. 출력은 `journalctl -u vmsctl-scan`에서 볼 수 있습니다. cron을
쓴다면 같은 명령을 `/etc/cron.d/vmsctl`에 적으세요(`17 3 * * * root ...`). 서버의 `--stale-after` 웹훅을 켜면
보고를 멈춘 호스트를 알려 줍니다.

## 대시보드에서 바로 스캔하기: 에이전트

타이머는 정해진 시각에 스캔합니다. 대시보드에서 호스트를 *지금* 스캔하고 싶다면 그 호스트에서 `vmsctl agent`를
서비스로 실행하세요. 에이전트는 바깥으로만 연결합니다(서버가 호스트에 접속하지는 않습니다). HTTPS 요청 하나를
열어 둔 채(롱 폴링) 기다리다가, 누군가 **지금 스캔**을 누르면 서버가 그 요청에 답을 보냅니다.

```sh
sudo vmsctl server token create --db /var/lib/vmsctl/server.db --name web-01 --host web-01 --key <공개키>   # --push와 같은, 호스트의 수집 토큰 (--key: `key generate`가 출력한 공개키)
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
# .deb 또는 .rpm 패키지로 설치했다면 /usr/bin/vmsctl
ExecStart=/usr/local/bin/vmsctl agent --server https://vmsctl.example.org:8443 --pin sha256/... \
  --token-file /etc/vmsctl/token --sign-key /etc/vmsctl/signing-key --allow-profile kisa-2026
Restart=always
RestartSec=10
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

서버가 에이전트에게 시킬 수 있는 일은 하나뿐입니다. **그 호스트 자신의** `--allow-profile` 목록에 적힌
프로파일(내장 프로파일 1~8개)로 스캔하는 것이고, 그것도 1분에 한 번까지입니다. 예외(waiver), 매개변수, 경로,
명령은 보낼 수 없습니다. `vmsctl.yaml`은 어디까지나 호스트에 있는 파일이고, 결과는 `vmsctl scan --push`와
같은 방식(같은 토큰, 같은 `--pin`, 같은 서명)으로 돌아갑니다. 에이전트는 허용하지 않은 프로파일의 요청이나
마지막 스캔 후 1분 안에 온 요청을 거절하고, 거절한 이유를 서버에 알립니다. 서버가 침해당하더라도 호스트가 위
한도 안에서 더 자주 스캔하게 만들 수 있을 뿐, 그 밖의 일은 할 수 없습니다. 에이전트는 기본 제공 프로파일로만
스캔합니다. `--pack`을 받지 않고 `VMSCTL_PACK`도 쓰지 않으며, `vmsctl.yaml`에서 정책 팩의 점검과 프로파일에 관한
설정은 빼고 읽습니다. 그래서 정책 팩으로 스캔하는 타이머와 환경 파일, `vmsctl.yaml`을 함께 써도 됩니다(팩 점검 항목의
예외에는 `profile: x-...`로 프로파일을 적어 두세요). 정책 팩으로 점검한 결과는 `vmsctl scan --pack ... --push`로 서버에 보냅니다(아래).

호스트가 결과를 한 번은 보낸 적이 있어야 하고(`vmsctl scan --push`), 토큰은 그 호스트에 묶여 있어야 합니다
(`--host`). 에이전트는 새로운 종류의 신원이 아니라 호스트의 토큰을 그대로 씁니다. 예약 스캔은 에이전트와 함께
계속 동작합니다.

**누가 요청할 수 있나요?** 버튼을 쓰려면 **operator** 토큰(`vmsctl server token create --scope operator
--any-host --name ops`)이나, 그 토큰으로 시작한 대시보드 세션이 필요합니다. operator는 `api` 토큰처럼 읽을 수
있고, 스캔도 요청할 수 있습니다. `api` 토큰으로 시작한 세션에서는 호스트의 에이전트가 연결됐는지는 보이지만
버튼은 나타나지 않습니다.

요청은 JSON `POST /api/v1/hosts/{id}/scan`이고 본문은 `{"profile": "kisa-2026"}`입니다. 브라우저 세션에서는
`Origin`이 서버 자신의 사이트일 때만 받아들이므로 다른 사이트의 페이지가 대신 요청할 수 없습니다(세션 쿠키도
`SameSite=Strict`입니다). 리버스 프록시 뒤에서는 `Host` 헤더를 바꾸지 말고 그대로 넘기세요. 응답은 다음과
같습니다.

- `202`: 작업을 만들었습니다.
- `409`: 최근 2분 안에 그 호스트의 에이전트가 폴링하지 않았거나, 에이전트가 그 프로파일을 허용하지 않습니다.
- `429`: 그 호스트의 스캔을 1분 안에 이미 요청했거나 아직 처리 중입니다.

모든 요청은 감사 기록에 남습니다(`scan-requested`, 요청한 토큰과 주소 포함). 대시보드는 에이전트가 연결된
호스트에만 버튼을 보여 주고, 요청이 대기 중인지, 스캔 중인지, 결과가 도착했는지, 실패했는지를 따라갑니다. 아무도
응답하지 않은 요청은 10분 뒤에 만료됩니다. `GET /api/v1/hosts/{id}/agent`로도 같은 상태를 볼 수 있습니다.

## 정책 팩의 결과

[정책 팩](packs.ko.md)으로 점검한 결과도 다른 결과와 똑같이 보냅니다(`vmsctl scan --pack DIR -p x-acme-baseline
--push ...`). 서버는 결과를 받은 그대로 보관합니다. 팩의 프로파일은 대시보드의 프로파일 선택기에 나타나고,
호스트 페이지에는 팩의 이름·버전·다이제스트가 표시됩니다. 서버는 팩 자체를 읽지 않으므로 팩에 들어 있는
점검 항목에는 "무엇을 점검하나" 설명이 나오지 않습니다.

한 결과가 밝힐 수 있는 팩은 최대 8개이고, 각 팩에는 이름, 버전, sha256 다이제스트가 있어야 합니다.
팩의 프로파일(`x-`로 시작하는 ID)로 점검한 결과는 반드시 그 팩을 밝혀야 합니다. 호스트마다 팩의 리비전이 달라도
페이지에서는 한 프로파일의 결과로 묶어서 셉니다. 스캔별 다이제스트는 저장된 문서에서만 구분되고 페이지에서는
구분되지 않습니다.

## 컨테이너 이미지

이미지 아카이브를 점검해서(`vmsctl scan --image-tar app.tar --push ...`, [docs/images.ko.md](images.ko.md))
보내면 호스트가 아니라 **이미지**로 저장됩니다. 이미지는 저장소 이름으로 구분하는 자산이고 호스트 ID가 없으며,
스캔마다 태그와 이미지 ID가 기록됩니다.

- 대시보드는 이미지를 호스트와 따로 보여 줍니다. 이미지가 하나라도 생기면 **이미지** 메뉴가 나타납니다.
- 개요, 추이, 매트릭스, 점검 항목, 오래 보고하지 않은 호스트, 보고 중단 알림 같은 전체 현황의 숫자는 호스트만
  셉니다.
- `GET /api/v1/hosts?kind=image`는 이미지를 나열합니다. 모든 호스트 항목에는 `kind`가 있고, 이미지의 스캔
  행에는 `imageRef`와 `imageDigest`가 있습니다.
- CI용 토큰은 접두어에 묶습니다(`server token create --host 'ghcr.io/acme/*'`). 접두어는 소유자 이름 뒤에
  `/*`로 끝나야 합니다. `ghcr.io/acme*`는 `ghcr.io/acme-evil`까지 받아들이게 되므로 거부합니다. 접두어는
  수집 토큰에만 쓸 수 있고, 접두어 토큰은 이미지용입니다. 접두어 아래의 호스트 결과는 거부하며, 에이전트는 호스트 하나를
  대표합니다.
- 이미지는 최근에 스캔한 순서로 나열합니다(`?sort=recent`).
- 같은 이름이 호스트이면서 이미지일 수는 없습니다.

## 회사 계정으로 로그인하기

대시보드는 조회 토큰으로 로그인합니다. 회사에서 이미 쓰는 로그인(Google, Entra ID, Okta, Keycloak 등 OIDC나
SAML)으로 사람들이 들어오게 하려면, 로그인을 처리하는 리버스 프록시를 서버 앞에 두고 프록시가 자신의 조회
토큰을 붙여 요청을 넘기게 하세요. vmsctl에는 이를 위한 로그인 코드를 일부러 넣지 않았습니다. 로그인은 웹
애플리케이션에서 가장 많이 공격받는 부분이기 때문입니다([ADR 0015](adr/0015-dashboard-sign-in.md)).

서버는 프록시 뒤에서 루프백 주소로만 요청을 받게 합니다.

```sh
vmsctl server run --db /var/lib/vmsctl/server.db --listen 127.0.0.1:8443 --plain-http --behind-proxy
vmsctl server token create --db /var/lib/vmsctl/server.db --scope api --name dashboard-proxy
```

nginx와 [oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/)를 쓰는 설정의 뼈대입니다.
`/etc/nginx/vmsctl-token.conf`에는 `proxy_set_header Authorization "Bearer hlt_api_...";`를 넣고, root만 읽을
수 있게 하세요. 이 값은 브라우저에 노출되지 않습니다.

```nginx
server {
    listen 443 ssl;
    server_name vmsctl.example.org;
    # ssl_certificate ...

    # 호스트는 자신의 수집 토큰으로 결과를 보내므로, 이 경로 하나만 로그인 없이 통과시킵니다.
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

직접 시험해 본 것은 서버 쪽입니다. 모든 요청에 조회 토큰이 붙으면 대시보드의 로그인 폼 없이도 동작하고, 수집
경로는 여전히 토큰으로 보호됩니다. 프록시 설정은 일반적인 설정을 옮긴 뼈대일 뿐이니 쓰시는 프록시의 문서와
대조해 보세요. 알아 둘 점은 다음과 같습니다.

- 서버 주소에 직접 닿을 수 있는 사람(같은 머신의 다른 사용자 등)은 로그인을 건너뜁니다. 서버는 루프백 주소나
  프록시만 닿을 수 있는 호스트에 두고, 그 주소에서 다른 프로세스가 포트를 열지 않게 하세요.
- 서버의 감사 기록에는 사람이 아니라 프록시의 토큰이 남습니다. 누가 접속했는지는 프록시의 접근 로그에 있습니다.
- 프록시를 통과한 사람은 모든 것을 읽을 수 있습니다. 로그인할 수 있는 사람은 프록시에서 제한하세요(그룹,
  도메인 등).
- 읽기뿐 아니라 프록시의 토큰으로 할 수 있는 일은 모두 할 수 있습니다. **프록시가 `admin` 토큰을 쓰면 프록시를 통과한 사람 모두가
  관리자가 됩니다.** 누가 예외를 등록하거나 취소해도 프록시가 한 것으로 기록됩니다. 프록시에는 `api` 토큰을 주세요. 관리자용으로는 같은
  로그인을 거치되 토큰을 붙이지 않는 주소를 따로 두고, 관리자가 각자의 토큰으로 대시보드에 로그인하게 하세요. 이 주소에서는 프록시가
  `Host` 헤더를 그대로 넘겨야 합니다(`proxy_set_header Host $http_host;`). 세션으로는 서버 자신의 사이트에서만 변경할 수 있기 때문입니다.
- 프록시의 토큰도 다른 토큰처럼 교체하세요. `server token create`로 새로 만들고, 파일을 바꾸고,
  `server token revoke`로 이전 것을 폐기합니다.

## 결과 읽기

호스트마다 스캔에 쓴 프로파일이 다를 수 있습니다(`--profile`, `essentials`, 정책 팩). 그래서 대시보드의 모든
숫자는 **프로파일 하나**를 기준으로 합니다. 개요, 호스트 목록, 매트릭스, 점검 항목 목록은 `?profile=ID`를 받고,
주지 않으면 가장 많은 호스트가 쓰는 프로파일을 씁니다. **v0.19 이전에는 `profile` 없이 부르면 모든 프로파일을
합쳐서 답했습니다. 그렇게 읽던 스크립트는 이제 프로파일 하나의 값을 받으므로, 예전처럼 전체를 합치려면
`?profile=all`을 붙이세요.**

그 프로파일의 결과가 없고 다른 프로파일의 결과만 있는 호스트는 숫자에 넣지 않습니다(보고를 멈췄다면 결과가 오래된(stale)
호스트로는 셉니다). 대시보드는 이런 호스트가 몇 대인지 알려 주고 목록에 표시합니다.
프로파일이 둘 이상이면 메뉴에서 프로파일을 고르고, 고른 값은 기억합니다.

화면에는 호스트마다 **그 프로파일의 최신 결과**가 나옵니다([ADR 0028](adr/0028-the-latest-result-of-each-profile.md)).
`--profile kisa-2026 --profile essentials`로 한 번에 스캔하든 프로파일마다 따로 스캔하든 화면은 같습니다. 프로파일마다 스캔 주기를 다르게 두어도
되고, 한 프로파일로 스캔해도 다른 프로파일의 결과는 그대로 남습니다. [결과에 서명하는](#서명된-결과) 호스트가 두 프로파일을 동시에 스캔해도
마찬가지입니다. 악화나 해결은 같은 프로파일의 직전 결과와 비교해 판단합니다.
더 이상 쓰지 않는 프로파일의 마지막 결과는 날짜와 함께 남고, 7일이 지나면 오래된 결과로 표시됩니다([이미지](#컨테이너-이미지)의 결과에는 이 표시가 붙지 않습니다). 이때부터 그 프로파일은 다른
프로파일이 있으면 기본으로 열리지 않고, 개요의 프로파일별 현황에 마지막으로 스캔한 때가 나옵니다. 이 결과는 저절로 지워지지
않습니다. 관리자가 그 호스트에서 [한 프로파일의 결과만 삭제](#한-프로파일의-결과만-삭제하기)할 수 있습니다.

조회 토큰(`--scope api`)이 있으면 스크립트나 CI에서도 서버가 아는 것을 물어볼 수 있습니다.

```sh
vmsctl server token create --db server.db --name ci --scope api
curl --cacert tls.crt -H "Authorization: Bearer hlt_api_..." https://vmsctl.example.org:8443/api/v1/overview
```

| 요청 | 응답 |
|---|---|
| `GET /api/v1/profiles` | 호스트에 결과가 있는 프로파일과 프로파일별 호스트 수(`hosts`, 이미지 포함), 가장 많은 호스트가 쓰는 프로파일(`default`. 프로파일의 결과가 호스트의 최신 스캔보다 7일 넘게 오래됐으면 쓰지 않는 것으로 보고, 호스트 결과가 하나도 없으면 이미지 기준), 각 프로파일의 제목. 프로파일마다 `fleet`(이미지를 뺀 호스트 기준: 호스트 수, 실패 항목이 있는 호스트 수, 상태별 개수, 통과율, 가장 최근 결과가 온 시각 `lastScanAt`)과, 기본 제공 프로파일이면 제목, 매핑한 점검 항목 수, 기준 전체 항목 수(`standardControls`, 일부만 매핑한 프로파일). 프로파일 목록과 별도로 `hosts`와 `images`는 어떤 프로파일로 스캔했든 서버에 있는 전체 호스트 수와 이미지 수입니다(1.3부터) |
| `GET /api/v1/trend` | 전체 호스트의 최근 추이를 하루에 한 점씩, 오래된 날부터: 호스트 수, 실패한 점검 항목이 있는 호스트 수, 그날 기준의 상태별 개수와 통과율, 그리고 그날 받은 스캔에서 각 호스트가 같은 프로파일로 한 직전 스캔보다 악화된 항목 수(`worse`)와 해결된 항목 수(`fixed`)(`?days=30`, 1~90). 저장된 스캔으로 계산하므로 `server prune`을 하면 볼 수 있는 날짜가 달라지고, 같은 답을 30초 동안 재사용합니다 |
| `GET /api/v1/overview` | 호스트 수, 실패한 점검 항목이 있는 호스트 수, 오래 보고하지 않은 호스트 수, 상태별 개수, 심각도와 호스트 수로 정렬한 실패 점검 항목(각각 고치면 오르는 통과율 `gain`, %p 단위), 최근 악화와 최근 해결(`?staleDays=7`). 1.3부터 이 점검 항목마다 `failingHosts`(실패한 호스트 가운데 통과율이 낮은 순으로 3대)가 있고, `lowestHosts`(통과율이 가장 낮은 호스트 12대. 호스트마다 상태별 개수와, 기본 제공 프로파일이면 영역별 개수 `areas`. 이 서버의 규칙에 없는 점검 항목은 `other`에 셉니다)와 `silentHosts`(결과가 오래된 호스트 가운데 가장 최근에 결과를 보낸 2대)도 들어 있습니다 |
| `GET /api/v1/hosts` | 호스트 목록과 각 호스트의 그 프로파일 최신 결과의 상태별 개수·통과율. `latestScan`, `lastScanAt`, `stale`도 그 결과의 값입니다(그 프로파일의 결과가 없는 호스트(`otherProfile`)이거나 `?profile=all`이면 최신 스캔의 값). `?profile=`을 주지 않으면 예전처럼 모든 값이 호스트의 최신 스캔에서 나옵니다. 그 스캔에 기본 프로파일의 결과가 없으면 개수와 통과율은 비어 있고 `otherProfile`이 true입니다. 그 프로파일의 최신 결과를 보거나 개요와 같은 기준으로 오래된 호스트를 찾으려면 프로파일을 지정하세요. `results`에는 어떤 프로파일을 요청하든 프로파일마다 최신 결과(`profile`, `scan`, `receivedAt`, `stale`)가 들어 있습니다(`?q=`, `?status=failing\|stale`, `?sort=name\|score\|last`, `?limit=`, `?offset=`, `?format=csv`, 이미지를 보려면 `?kind=image`, 레이블이 있는 호스트만 보려면 `?label=env%3Dprod`). 호스트마다 `os`, `labels`(최신 결과가 알려 준 값이고 개수에 상한이 있습니다), `agentOnline`, 그 프로파일로 한 최근 스캔의 통과율 `trend`도 들어 있습니다(`?profile=all`이면 프로파일과 관계없이 스캔마다의 통과율). CSV(`?format=csv`)의 마지막 열 `waived_on_server`는 `WAIVED` 가운데 [서버에 등록한 예외](#서버에-등록하는-예외) 때문인 항목의 수입니다. `?waivers=true`(1.2부터)를 붙이면 `trend` 대신 `serverWaivers`가 들어 있습니다. `results`의 결과에서 지금 서버의 예외가 적용되는 점검 항목마다 `profile`, `control`과 그 예외(`waiver`)를 프로파일 구분 없이 모두 알려 줍니다(`?profile=`을 주지 않으면 최신 스캔에 대해서만). 이때는 한 번에 2,000대까지(`?limit=`) 받을 수 있어, 호스트와 예외가 모두 같은 시점의 값입니다 |
| `GET /api/v1/labels` | 호스트의 최신 결과에 있는 레이블과 레이블마다 호스트 수. 호스트가 많은 레이블부터 200개까지이며, `?label=`에 쓸 수 있는 값입니다(이미지는 `?kind=image`, 1.3부터). 대시보드의 호스트 목록에서는 필터로 고를 수 있습니다 |
| `GET /api/v1/controls`, `GET /api/v1/controls/PROFILE/ID` | 점검 항목 전체와 최신 결과의 상태별 개수(기본 제공 프로파일이면 `area`도). 점검 항목 하나의 경우 해당 호스트(호스트마다 그 프로파일의 최신 스캔 `scanId`, 실패한 호스트는 실패가 이어지기 시작한 스캔 시각 `failingSince`와, 기본 제공 점검 항목이면 그 호스트에서 실패한 점검 `failingChecks`), 그 항목에 실패한 호스트 중 점검마다 그 항목의 매개변수로 실행한 결과가 몇 대에서 실패했는지(`checkFails`. 서버가 점검 목록을 모르는 정책 팩의 항목이면 그 호스트들에서 실패한 모든 점검), 무엇을 점검하는지, 어떻게 고치는지. `GET /api/v1/controls/PROFILE/ID/info`는 마지막 부분만 줍니다(서버에 규칙이 없는 점검 항목은 404). 대시보드는 기본 제공 점검의 조치 방법을 호스트가 보낸 결과가 아니라 여기서 가져오므로, 호스트가 대시보드의 조치 안내를 바꿀 수 없습니다([ADR 0018](adr/0018-fix-text-comes-from-the-rules.md)). 기본 제공 점검 항목의 제목과 심각도도 서버의 규칙을 따릅니다([ADR 0022](adr/0022-built-in-titles-come-from-the-rules.md)) |
| `GET /api/v1/checks?ids=ID,ID` | 기본 제공 점검의 규칙(무엇을 보는지, 어떻게 고치는지). ID는 50개까지이고, 서버에 규칙이 없는 ID는 빠집니다. 정책 팩의 점검 항목이 기본 제공 점검을 쓸 때 대시보드가 이 내용으로 조치 방법을 보여 줍니다([ADR 0021](adr/0021-built-in-checks-under-a-pack-control.md)) |
| `GET /api/v1/remediation?format=csv` | 조치 순서를 스프레드시트용 표로: 점검 항목은 고칠 순서대로, 항목마다 호스트는 오래 실패한 순서로 한 줄씩, 실패가 시작된 시각과 그 호스트에서 실패한 그 항목의 점검, 조치 방법(서버의 규칙)과 함께 줍니다. 그 항목의 매개변수로 실행한 실패 점검이 없으면 그 항목의 모든 점검의 조치 방법을, 서버가 점검 목록을 모르는 정책 팩의 항목이면 빈칸을 넣습니다. `?lang=ko`로 한국어, `?severity=`·`?area=`로 화면처럼 거를 수 있고, 조치 순서에서 내려받을 수 있습니다 |
| `GET /api/v1/matrix` | 모든 호스트의 모든 점검 항목의 최신 상태. 가장 많이 실패한 호스트가 먼저 나오고, 기본 제공 프로파일의 점검 항목에는 `area`(영역)가 붙습니다. `?severity=high`와 `?area=files`로 그 심각도나 영역의 열만 남길 수 있습니다. `?format=csv`를 붙이면 스프레드시트용 표(호스트마다 한 행, 점검 항목마다 한 열, `?lang=ko`로 열 제목을 한국어로)로 받으며, 대시보드의 매트릭스 화면에서 내려받을 수 있습니다 |
| `GET /api/v1/hosts/ID` | 호스트 하나의 최신 점검 항목과, 그 프로파일로 스캔한 이력(`?profile=all`이거나 그 프로파일의 결과가 없으면 전체 이력). `newestScan`은 프로파일에 관계없이 이 호스트의 최신 스캔입니다 |
| `GET /api/v1/waivers` | [서버에 등록한 예외](#서버에-등록하는-예외) 목록과 조건에 맞는 개수(`total`). 유효한 예외가 먼저, 그중에서도 먼저 끝나는 예외가 맨 위에 나옵니다. 예외마다 호스트나 이미지, 프로파일, 점검 항목, 리비전, 이유, 마지막 날, 등록한 주체와 시각, 상태 `state`(`active`, `stale`, `expired`, `revoked`), 최신 결과의 상태 `hostStatus`, 지금 적용되고 있는지(`applies`), 14일 안에 끝나는지(`ending`), 점검 항목의 제목과 심각도(`severity`), 함께 등록한 예외의 수와 그중 유효한 수(`batchSize`, `batchInForce`)가 들어 있고, 새 예외로 바꿀 수 있으면 `waivable`도 있습니다. `counts`는 어떤 상태를 요청하든 상태별 개수와 `ending`의 개수를 알려 줍니다(`?state=`에는 상태와 `ending`을 쉼표로 여러 개 적을 수 있음, `?host=ID`, `?batch=`, `?limit=100`(최대 500), `?offset=`) |
| `POST /api/v1/waivers`, `POST /api/v1/waivers/ID/revoke` | admin 토큰으로 서버에 예외를 등록하고 취소합니다. [아래](#서버에-등록하는-예외)를 보세요 |
| `POST /api/v1/hosts/ID/profiles/delete` | admin 토큰으로 호스트에서 [한 프로파일의 결과만 삭제](#한-프로파일의-결과만-삭제하기)합니다 |
| `GET /api/v1/scans/ID` | 저장된 결과를 받은 그대로. `?format=csv`를 붙이면 `vmsctl scan --format csv`와 같은 스프레드시트용 CSV 보고서(대시보드의 호스트 이력 화면에서 내려받을 수 있습니다) |
| `GET /api/v1/diff?old=ID&new=ID` | 두 스캔 사이에서 바뀐 것(`vmsctl diff`와 같습니다) |

이 응답들의 상태와 개수는 서버가 판단한 값입니다. 호스트가 `FAIL`이나 `MANUAL`로 보낸 점검 항목도
[서버에 등록한 예외](#서버에-등록하는-예외)가 적용되는 동안에는 여기서 `WAIVED`로 나옵니다. `GET /api/v1/scans/ID`는 언제나
호스트가 보낸 문서를 그대로 돌려주고, `GET /api/v1/diff`도 그 문서끼리 비교합니다.

**감사용 보고서.** `vmsctl report --server`는 읽기 토큰으로 서버에 있는 모든 호스트의 최신 결과를 받아
`vmsctl report`의 HTML 보고서를 만듭니다. 네트워크 요청을 하지 않는 파일 하나라서 그대로 전달하거나 보관할 수 있습니다.

```sh
vmsctl report --server https://vmsctl.example.org:8443 --token-file read.token --profile kisa-2026 -o kisa-2026-q4.html
```

`--label env=prod`와 `--kind image`는 대시보드의 호스트 목록처럼 대상을 고릅니다. `--profile`을 주면 그 프로파일의 점검
항목만 넣고, 그 프로파일의 결과가 없는 호스트는 뺍니다. `--profile`을 주지 않으면 프로파일마다 따로 스캔하는 호스트는
`web-01 (essentials)`, `web-01 (kisa-2026)`처럼 프로파일별 최신 결과로 나뉘어 들어갑니다. 보고서의 안내(Notes)에는 뺀 것(읽을 수 없는 결과,
그 프로파일이 없는 호스트)과 `--stale-days`(기본 7일) 동안 결과를 보내지 않은 호스트가 적힙니다. 결과는 보고서를 만드는
컴퓨터에서 받아 결과 파일과 똑같이 검사하고, 조치 방법과 제목, 심각도는 그 vmsctl의 규칙을 따릅니다(ADR 0018, 0022).
서버는 읽기 API에 답할 뿐입니다. 조건에 맞는 호스트가 2,000대를 넘거나 읽는 도중 목록이 바뀌면 거절하므로, 대상이 많으면
`--label`로 범위를 좁혀 주세요.

보고서의 상태는 대시보드와 같습니다(1.2부터). [서버에 등록한 예외](#서버에-등록하는-예외)가 적용되는 점검 항목은 보고서에서도
`WAIVED`입니다. 어떤 예외가 유효한지는 서버가 알려 주고, 명령은 호스트의 결과가 `FAIL`이나 `MANUAL`인 항목에만 적용합니다.
이런 항목에는 *Waived on the server*라는 표시와 함께 예외의 ID, 이유, 마지막 날, 등록한 주체, 호스트가 보고한 상태가 나옵니다.
호스트가 보낸(서명했을 수도 있는) 결과의 일부로 오해하지 않게 하기 위해서이며, 보고서 맨 위의 안내에 그 개수도 적힙니다.
호스트가 보고한 상태 그대로 보고서를 만들려면 `--no-server-waivers`를 붙이세요. 1.2보다 오래된 서버는 어떤 예외가 있는지 알려 주지
않습니다(예외를 등록하는 기능이 없습니다). 이때는 그 사실을 표준 오류로 알리고, 호스트가 보고한 상태로 보고서를 만듭니다.

### 대시보드 세션

대시보드는 조회 토큰을 세션으로 한 번 바꿔 씁니다. `{"token": "hlt_api_..."}`를 담아 `POST /api/v1/login`(콘텐츠
타입은 `application/json`)을 보내면 `hl_session` 쿠키가 설정됩니다(`HttpOnly`, `SameSite=Strict`, TLS에서는
`Secure`). `POST /api/v1/logout`으로 세션을 끝내고, `GET /api/v1/session`으로 세션이 아직 유효한지 확인합니다.
이 응답에는 세션을 시작한 토큰의 이름과 범위(`name`, `scope`. 로그인 응답에도 있습니다), 그 토큰으로 할 수 있는 일(`canScan`, `canWaive`, `canDelete`)도 들어 있습니다.
세션은 사용하지 않은 채 8시간이 지나거나 만든 지 24시간이 지나면, 또는 토큰이 폐기되거나 만료되면 끝납니다.
토큰 하나에 세션은 최대 20개까지 둡니다. 쿠키로는 `GET` 요청을 할 수 있고, 토큰에 권한이 있으면 스캔 요청과
예외 등록·취소, 한 프로파일의 결과 삭제도 할 수 있습니다. 이런 변경 요청은 본문이 JSON이고 `Origin`이 서버 자신의 사이트일 때만 받아들이므로, 다른 사이트의
페이지가 대신 보낼 수 없습니다. 로그인은 주소당 분당 10번으로 제한합니다. TLS 프록시 뒤(`--plain-http --behind-proxy`)에서는 서버가 `Secure` 속성을 정할 때
`X-Forwarded-Proto`를 믿고, 클라이언트 주소는 마지막 `X-Forwarded-For`를 믿습니다. 프록시가 실제로 앞에 있을
때만 켜세요.

통과율은 PASS ÷ (PASS + FAIL + ERROR + MANUAL)입니다. 판정하지 못한 결과는 통과율에 불리하게 작용하고,
NOT_APPLICABLE과 WAIVED는 비율 계산에서 빼고 옆에 따로 표시합니다. 호스트가 `staleDays` 동안 그 프로파일의
결과를 보내지 않으면 결과가 오래된(stale) 호스트입니다.

## 서버에 등록하는 예외

호스트의 [`vmsctl.yaml`](configuration.ko.md#예외waiver)에 적은 예외는 그 호스트가 스캔할 때 적용됩니다. 서버에도 예외를
따로 등록할 수 있습니다. 호스트의 파일을 고치지 않고 한곳에서 관리하며, 등록하는 즉시 적용됩니다([ADR 0023](adr/0023-waivers-on-the-server.md)).
등록과 취소는 `admin` 토큰으로 대시보드나 API에서 하거나, 서버가 있는 머신에서 명령으로 합니다.

```sh
vmsctl server host list --db server.db                     # 호스트와 이미지의 번호 확인
vmsctl server waiver add --db server.db --host 4,7 --profile kisa-2026 --control U-01 \
  --reason "보안팀 승인(SEC-142)" --expires 2027-03-31
vmsctl server waiver list --db server.db                   # 유효한 예외. --all은 만료·취소된 것까지
vmsctl server waiver add --db server.db --replace 12 --expires 2027-06-30
vmsctl server waiver revoke --db server.db 12 --reason "새 이미지에서 해결"
```

**대시보드에서 관리하기.** `admin` 토큰으로 로그인하세요(`vmsctl server token create --scope admin --name kim`, 사람마다 하나씩). 호스트
페이지에서 *실패*나 *수동 확인*인 점검 항목을 열고 *서버에서 예외 처리*를 누르면 됩니다. 점검 항목 페이지에서는 호스트를 골라 여러 대를 한
번에 처리하며, 한 대라도 등록할 수 없으면 모두 등록하지 않습니다. *예외* 페이지에는 적용 중인 예외, 14일 안에 끝나는 예외, 다시 확인해야
하는 예외(`stale`), 종료되거나 취소된 예외가 나옵니다. 한 점검 항목에 함께 등록한 예외는 점검 항목, 이유, 등록한 주체, 마지막 날을 한 번만 적고 그 옆에
호스트를 모아 하나로 보여 줍니다. 여기서 호스트별로 예외를 교체하거나(마지막 날이나 이유를 바꿀 때, 또는 호스트가 지금 쓰는 프로파일
리비전에 맞출 때), 취소하거나(호스트 페이지에서도 가능), 함께 등록한 예외를 한 번에 취소합니다. 화면을 연 뒤에 결과나 예외가 바뀌었으면 서버가 요청을 거부하고 아무것도
저장하지 않으며, 화면에는 새로 불러와 다시 확인하라는 안내가 나옵니다. 예외 페이지와 *예외*의 출처(호스트의 파일인지 서버인지, 이유, 마지막 날,
등록한 주체)는 조회 토큰이면 모두 볼 수 있습니다. 바꾸는 버튼은 `admin`에게만 보이고, 권한은 요청마다 서버가 확인합니다. 적용 중인 예외는
[`vmsctl.yaml`](configuration.ko.md#예외waiver)에 붙여 넣을 내용으로도 만들 수 있습니다.

![예외 페이지: 적용 중인 예외마다 점검 항목, 이유, 마지막 날, 등록한 주체와 호스트가 나옵니다](demo/dashboard-waivers.png)

**적용 범위.** 예외 하나는 호스트(또는 이미지) 하나의 점검 항목 하나에 적용됩니다. 그 프로파일의 최신 결과가 `FAIL`이나 `MANUAL`인 점검
항목만 대상이고, 마지막 날(`--expires`, UTC, 최대 366일 뒤)이 끝날 때까지 유효합니다. 이유는 필수이며 한 줄, 500자까지입니다.
`PASS`, `NOT_APPLICABLE`, `ERROR`에는 적용되지 않고, `ERROR`인 점검이 하나라도 있는 점검 항목에도 적용되지 않습니다. 예외가
적용된 점검 항목은 `WAIVED`로 나올 뿐 `PASS`가 되지 않습니다. 예외는 등록할 때의 프로파일 리비전(정책 팩의 프로파일이면
다이제스트도)에 묶입니다. 이후 결과의 리비전이 달라지면 점검 항목은 다시 `FAIL`로 나오고 예외는 목록에 `stale`로 표시되므로,
내용을 확인한 뒤 새 예외로 바꾸거나 취소하세요. 이미지에 등록한 예외는 그 이미지 이름의 모든 태그에 적용됩니다.

**여러 호스트에 한 번에.** `--host 4,7`처럼 주면 호스트마다 예외가 하나씩 등록됩니다. 하나라도 등록할 수 없으면 모두 등록하지
않습니다. 함께 등록한 예외는 배치 ID가 같아서 `waiver revoke --batch ID`로 한 번에 취소할 수 있습니다. 나중에 추가된 호스트에는
적용되지 않습니다.

**바꾸기.** 등록한 예외는 수정할 수 없습니다. 마지막 날이나 이유를 바꾸려면 `--replace ID`를 쓰세요. 같은 호스트와 점검 항목에
새 예외를 등록하면서 이전 예외를 취소합니다. 만료된 예외를 연장할 때도 같은 방법을 씁니다.

**API로 관리하기.** `POST /api/v1/waivers`는 예외를 하나 또는 여러 개 등록합니다. 여러 개일 때 하나라도 등록할 수 없으면 모두 등록하지
않습니다. 취소는 `POST /api/v1/waivers/ID/revoke`로 합니다.

```sh
vmsctl server token create --db server.db --name kim --scope admin    # 관리자마다 하나씩. 누가 등록했는지 예외에 남습니다
curl --cacert tls.crt -H "Authorization: Bearer hlt_adm_..." -H "Content-Type: application/json" \
  -d '{"waivers": [{"host": 4, "profile": "kisa-2026", "control": "U-01", "revision": 3,
                    "reason": "보안팀 승인(SEC-142)", "expires": "2027-03-31"}]}' \
  https://vmsctl.example.org:8443/api/v1/waivers
curl --cacert tls.crt -H "Authorization: Bearer hlt_adm_..." -H "Content-Type: application/json" \
  -d '{"reason": "새 이미지에서 해결"}' https://vmsctl.example.org:8443/api/v1/waivers/12/revoke
```

- `waivers`의 항목마다 `host`(호스트나 이미지의 번호), `profile`, `control`, `reason`, `expires`를 적습니다. 기존 예외를 바꿀 때는
  `replaces`에 그 예외의 ID를 적고 새 `reason`이나 `expires`를 함께 보냅니다.
- `revision`(정책 팩이면 `digest`도)에는 확인한 결과에 나온 프로파일의 값을 적습니다. 그사이 호스트의 최신 결과가 다른 리비전으로
  바뀌었으면 등록을 거부하므로, 점검 항목을 다시 확인하세요. 적지 않으면 최신 결과를 기준으로 등록합니다.
- 취소할 때 본문에 `"wholeBatch": true`를 넣으면 그 예외와 함께 등록한 예외 중 유효한 것을 모두 취소합니다.
- 응답의 `waivers`에는 등록한 예외(201, `batch` 포함)나 취소한 예외(200)가 들어 있습니다. 실패하면 `error`에 이유가 나옵니다. 요청이
  잘못됐으면 400, 호스트나 예외가 없으면 404, 최신 결과나 기존 예외와 맞지 않으면 409, 본문이 너무 크면 413입니다. 서버가 모르는
  필드가 있어도 거부합니다. `revision`이나 `digest`가 `null`이어도 거부합니다. 필드 이름을 잘못 적거나 값이 비었을 때
  비교 없이 넘어가는 일을 막기 위해서입니다.
- 요청 하나로 예외를 5,000개까지 등록할 수 있고 본문은 4 MiB까지입니다. 토큰마다 분당 60번까지 요청할 수 있습니다(`--rate`).

**바뀌는 것과 바뀌지 않는 것.** 예외를 등록하거나 취소하거나 기간이 끝나면 현재 상태를 보여 주는 화면(전체 현황, 호스트,
점검 항목, 조치 순서, 매트릭스)과 그 CSV, `vmsctl report --server`에 바로 반영됩니다. `GET /api/v1/hosts/ID`와 `GET /api/v1/controls/PROFILE/ID`에서
예외가 적용된 점검 항목에는 필드가 두 개 더 있습니다. `hostStatus`는 호스트가 보고한 상태이고, `waiver`에는
`source: "server"`와 예외의 ID, 이유, 마지막 날, 등록한 주체가 들어 있습니다. 호스트의 `vmsctl.yaml`로 예외 처리된 점검 항목은
`waiver`가 `source: "host"`이고, 서버에 등록한 예외의 영향을 받지 않습니다. 예외를 등록할 수 있는 점검 항목에는 `waivable`이 있고,
등록할 때 함께 보낼 `revision`(정책 팩이면 `digest`도)이 들어 있습니다. `GET /api/v1/matrix`에서는 서버의 예외로 `WAIVED`가 된 열의 번호가
호스트마다 `waivedOnServer`에 나옵니다. 지난 기록은 바뀌지 않습니다. 호스트 이력의 각
스캔과 악화·해결 여부는 스캔이 도착했을 때 유효했던 예외를 기준으로, 추이의 각 점은 그 시점에 유효했던 예외를 기준으로
판단합니다. 실패가 시작된 시각은 호스트가 보고한 상태로 계산합니다. 저장된 결과(와 그 CSV인 `GET /api/v1/scans/ID?format=csv`)는 그대로 두고 호스트에도 아무것도 보내지
않으므로, 그 호스트에서 `vmsctl scan`을 실행하면 여전히 `FAIL`로 나옵니다.

**기록과 검증.** 예외를 등록하거나 취소할 때마다 그 내용의 다이제스트, 토큰의 ID와 이름, 요청이 온 주소가 감사 기록에 남습니다. 데이터베이스를 직접 고쳐 예외를
만들거나, 바꾸거나, 지우거나, 되살리면 `vmsctl server verify`가 찾아냅니다. 호스트를 삭제하면 그 호스트의 예외도 취소됩니다.
호스트 ID 없이 보고하던 호스트가 ID를 보내기 시작할 때도 마찬가지입니다. 예외는 호스트의 이름과 호스트 ID가 등록할 때와 같을
때만 적용됩니다.

## 서버 운영하기

systemd 서비스로 실행하려면 `/etc/systemd/system/vmsctl-server.service`를 만듭니다. 상태 디렉터리는 임시
사용자가 만들고 소유합니다.

```ini
[Unit]
Description=vmsctl server
After=network-online.target

[Service]
DynamicUser=yes
StateDirectory=vmsctl
# .deb 또는 .rpm 패키지로 설치했다면 /usr/bin/vmsctl
ExecStart=/usr/local/bin/vmsctl server run --db /var/lib/vmsctl/server.db --listen :8443
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

서버를 멈추면(`systemctl stop`이 보내는 SIGTERM) 진행 중인 요청이 끝나기를 최대 10초 기다린 뒤 종료 코드 0으로
끝납니다. 에이전트의 롱 폴링 요청은 곧바로 끝나므로, 에이전트만 연결돼 있으면 바로 멈춥니다. 에이전트는 다시
폴링하다가 서버가 다시 실행되면 이어서 연결합니다. 10초가 지나도 끝나지 않은 요청은 끊고 처리를 마무리할 시간을
5초 더 준 뒤, 서버는 오류로 끝납니다. 컨테이너에서는 이 15초보다 넉넉하게 멈출 시간을 주세요(`docker stop -t 20`,
Compose라면 `stop_grace_period: 20s`). Docker는 기본으로 10초 뒤에 프로세스를 강제로 끝냅니다.

토큰은 `sudo systemd-run --pipe --property=DynamicUser=yes --property=StateDirectory=vmsctl vmsctl server
token create --db /var/lib/vmsctl/server.db ...`로 만들거나, 명령을 root로 실행하세요.
root로 실행하면서 데이터베이스가 새로 만들어졌다면 소유자를 서버의 사용자로 바꿔야 합니다
(`sudo chown --reference=/var/lib/vmsctl /var/lib/vmsctl/server.db`). 서버는 다른 사용자가 읽을 수 있는 데이터베이스를 거부합니다.

컨테이너로 실행하려면 대시보드가 들어 있는 바이너리, 빈 `scratch` 이미지, uid 65532가 소유한 데이터용 볼륨을
씁니다.

```dockerfile
FROM scratch
COPY vmsctl /vmsctl
VOLUME /data
EXPOSE 8443
USER 65532:65532
ENTRYPOINT ["/vmsctl", "server", "run", "--db", "/data/vmsctl.db", "--listen", ":8443"]
```

**백업과 보존 기간.** `vmsctl server backup FILE`은 서버가 실행 중이어도 일관된 사본을 만듭니다(파일이 이미
있으면 안 되고, 만든 사용자만 읽을 수 있습니다). 복원하는 방법은 [아래](#백업-복원)에 있습니다. 서버는
`--retention`(기본 400일, `0`이면 모두 보관)보다 오래된 스캔을 하루에 한 번 지우되, 호스트마다 프로파일별 최신 스캔은 항상
남깁니다. `vmsctl server prune --older-than 9600h`는 같은 정리를 한 번 실행하고, `vmsctl server stats`는
데이터베이스에 든 내용을 보여 줍니다. 업그레이드는 바이너리를 바꾸는 것으로 끝납니다. 서버가 시작할 때 스키마를
자동으로 올립니다. 1.1에서 1.2로 올릴 때는 저장된 결과를 모두 한 번씩 읽은 뒤에 서버가 요청을 받기
시작합니다(노트북에서 결과 60,000건에 15초). 그동안 표준 오류에 업그레이드 중이라는 안내가 나오고, 중간에 멈추면 다음에
시작할 때 이어서 진행합니다. 업그레이드 전에는 백업을 해 두세요. 바꾸기 전 바이너리로 해도, 새 바이너리로 해도 됩니다:
`backup`, `stats`, `token list`, `host list`, `waiver list`, `verify`는 읽기만 하는 명령이라 데이터베이스를 있는 그대로 열고
스키마를 올리지 않습니다. 그래서 새 바이너리로 만든 백업도 이전 스키마 그대로이고, 바꾸기 전 버전이 열 수 있습니다.
데이터베이스를 바꾸는 명령(`token create`와 `revoke`, `waiver add`와 `revoke`, `prune`, `host delete`(`--profile`을 붙일 때도)와 `reset-key`)은 서버처럼 먼저
스키마를 올립니다. `run`을 포함해 데이터베이스를 여는 서버 명령은 모두, 더 새로운 vmsctl이 스키마를 올린
데이터베이스를 건드리지 않고 거부합니다(종료 코드 2). 이전 릴리스로 되돌리려면 서버를 멈추고 업그레이드 전에 만든
백업을 복원하세요. 새 바이너리의 데이터베이스를 바꾸는 명령은 서버부터 올린 뒤에 쓰세요. 그 명령이 스키마를 올린
데이터베이스에서 이전 버전의 서버가 계속 돌고 있으면 결과 저장을 거부할 수 있습니다.

**규모.** 서버 데이터는 SQLite 파일 하나에 들어갑니다. 호스트 2,000대를 일주일 동안 매일 점검한 결과(14,000건, JSON으로 약 850 MiB)로 노트북에서 재 보면 대시보드의 화면마다 0.5초 안에 응답합니다. 서버에 예외를 5,000개 등록해도 마찬가지입니다(v1.3 기준. 소스에서 `VMSCTL_LOAD_HOSTS=2000 VMSCTL_LOAD_WAIVERS=5000 go test ./internal/server -run TestLoadReadAPI -v`로 직접 잴 수 있습니다). 다만 조치 순서의 CSV는 1초 가까이 걸립니다. 응답 시간은 주로 호스트 수에 따라 늘어나고, 이력이 길어지는 영향은 작습니다(일주일 대신 4주: 대부분의 화면은 그대로이고, 점검 항목 상세가 최대 1.5배 정도, 30일 추이가 0.1~0.3초 걸립니다). 이력을 모두 읽는 조치 순서의 CSV는 예외로, 4주치면 2초 가까이 걸립니다. 추이를 빨리 계산하려고 서버는 추이에 나오는 기간의 스캔에서 호스트가 보고한 상태를 메모리에 둡니다. 호스트 2,000대의 4주치가 10 MiB 정도이고, 최대 128 MiB까지만 씁니다. 서버를 시작하면 백그라운드에서 1~2초 동안(컴퓨터를 켠 뒤 파일을 처음 읽을 때는 더 오래) 읽어 두며, 그 전에 추이를 열면 그만큼 기다립니다([ADR 0025](adr/0025-reported-statuses-in-memory.md)).

### 백업 복원

서버를 멈추고 백업 파일을 `--db` 경로에 복사한 다음, 소유자를 서버의 사용자로 바꾸세요. root가 복사한
파일은 root 소유라서, 그대로 두면 위의 서비스가 데이터베이스를 열지 못합니다(`permission denied`).

```sh
sudo systemctl stop vmsctl-server
sudo rm -f /var/lib/vmsctl/server.db-wal /var/lib/vmsctl/server.db-shm   # 이전 데이터베이스의 파일이 남아 있으면 지웁니다
sudo install -m 600 backup.db /var/lib/vmsctl/server.db
sudo chown --reference=/var/lib/vmsctl /var/lib/vmsctl/server.db
sudo systemctl start vmsctl-server
```

새 서버로 옮길 때는 `/var/lib/vmsctl`부터 만드세요(`sudo install -d -m 700 /var/lib/vmsctl`). `tls.crt`와 `tls.key`도 함께
옮기고 소유자를 똑같이 바꾸세요. 두 파일이 없으면 서버가 인증서를 새로 만들어, 호스트에 설정해 둔 `--pin`이 맞지 않게 됩니다.

토큰도 백업을 만든 시점의 상태로 돌아갑니다. 백업 이후에 폐기한 토큰은 다시 쓸 수 있게 되므로, `vmsctl server token list`로
확인하고 다시 폐기하세요.

## 서버가 확인하는 것

- 유효한 토큰인지. 수집 토큰은 호스트 이름 하나(`--host`)에 묶이고, 첫 결과에 담긴 호스트 ID가 고정되어 이후에
  다른 ID로 오는 결과는 거부합니다. `--any-host`는 모든 호스트를 대표할 수 있는 토큰을 만드는 옵션이며, 명시적으로
  선택해야 합니다.
- 결과의 형식이 올바른지(`vmsctl report`의 검사와 같습니다). 크기는 최대 2 MiB(`--max-result-bytes`), 점검 항목은
  500개, 점검은 5000개까지이며, 식별자는 출력 가능한 문자여야 하고 시작 시각은 서버의 시계와 가까워야 합니다.
  스캔 ID는 호스트당 한 번만 저장하고, 이미 아는 호스트 이름에 두 번째 호스트 ID를 주지 않습니다.
- 토큰 하나는 분당 60개의 결과(`--rate`)까지 보낼 수 있고, 잘못된 토큰으로 오는 요청은 주소별로 속도를 제한합니다.
- 모든 일을 감사 테이블에 기록하며, 각 행은 앞 행의 해시를 이어받습니다. `vmsctl server verify`가 이 사슬을
  다시 계산해 마지막 해시를 출력합니다. 나중에 바뀐 것을 알아채도록 이 값을 다른 곳에 따로 적어 두세요.

## 서명된 결과

호스트가 보내는 결과에 서명하게 할 수 있습니다. 그러면 나중에 결과를 저장한 서버가 침해당하더라도, 그 호스트의
키가 무엇이라고 말했는지에 대한 증거로 쓸 수 있습니다.

```sh
sudo install -d -m 755 /etc/vmsctl
sudo vmsctl key generate /etc/vmsctl/sign.key      # 호스트마다 한 번. 지문을 출력합니다
sudo VMSCTL_TOKEN=hlt_ing_... vmsctl scan --push https://vmsctl.example.org:8443 \
  --sign-key /etc/vmsctl/sign.key
```

서버는 호스트가 처음 보낸 서명된 결과에서 키를 등록합니다(처음 본 키를 믿는 방식). 훔친 토큰으로 남이 먼저 자기
키를 등록하는 일을 막으려면, 토큰을 만들 때 호스트의 공개 키에 묶으세요. `vmsctl server token create --name
web-01 --host web-01 --key <공개키>`로 만들면 그 키로 서명한 결과만 받습니다.

그 뒤로 서버는 그 호스트의 결과 중 서명이 없거나 다른 키로 서명된 것을 거부합니다(토큰만 훔쳐서는 더 이상
충분하지 않습니다). 대시보드에는 그 호스트가 서명한다는 표시와 키의 지문이 나옵니다.

`vmsctl server verify`는 저장된 모든 스캔을 두 가지와 대조합니다. 하나는 결과를 받을 때 해시로 이어진 감사
기록에 남긴 문서의 다이제스트와 서명에 쓴 키이고, 다른 하나는 서명 자체입니다. 그래서 다음과 같은 변조를 모두
찾아냅니다.

- 데이터베이스에서 나중에 바뀐 결과
- 제거되었거나 바꿔치기된 서명
- 저장된 문서와 다르게 대시보드에 보이는 점검 항목과 실패한 점검
- 저장된 문서와 다른 프로파일 리비전, 정책 팩, `ERROR` 점검 표시
- 저장된 문서와 다른 스캔 ID, 시작 시각, 버전, 이미지
- 마지막 스캔 시각, 운영체제, 라벨, 종류가 마지막 결과와 다른 호스트
- 다른 호스트나 다른 시각, 다른 프로파일로 옮겨진 스캔
- 호스트가 존재하지 않는 스캔
- 프로파일의 결과로 올라 있지만 실제로는 없는 스캔
- 스캔이나 그 호스트의 행에 있는, 서버가 쓰지 않는 타입의 값
- 수신 기록이 없는 스캔

문제 종류마다 ID를 20개까지 출력하고, 나머지도 끝까지 점검합니다.

다음 네 가지는 저장된 문서와 비교하지 않습니다.

- 내장 점검 항목과 점검의 제목과 심각도. 스캔을 받은 서버의 규칙에서 가져온 값이기 때문입니다(정책 팩의 제목과
  심각도는 비교합니다).
- 해당 열이 생기기 전의 릴리스가 비워 둔 값. 열이 추가된 시각은 데이터베이스에 적혀 있을 뿐, 감사 기록이 보증하지는
  않습니다.
- 마지막 결과가 정리된 호스트의 운영체제와 라벨. 서버의 시계를 뒤로 돌린 뒤에만 생기는 일입니다.
- 서버가 직접 관리하는 호스트 정보(처음 본 시각, 에이전트, 등록된 키)

삭제된 결과도 알려 주지 않습니다. 다만 호스트의 마지막 결과가 없어졌다면 그 호스트를 문제로 보고합니다.

호스트 ID 없이 보고하던 호스트가 ID를 보내기 시작해도 그 전에 받은 결과는 정상으로 봅니다. 다른 호스트 ID가 적힌
결과는 정상으로 보지 않습니다. 서버가 도는 중에도 실행할 수 있고, 그사이 들어오거나 삭제된 결과는 문제로 보고하지
않습니다. 복원한 백업을 점검할 때는 점검이 끝난 뒤에 그 파일로 서버를 시작하세요. 그 전에 시작하면 데이터베이스가
잠겨 있다는 오류가 납니다.

서명하는 호스트는 과거로 돌아갈 수 없습니다. 같은 프로파일의 최신 스캔보다 늦게 시작하지 않은 서명된 결과는
거부합니다(원본이 정리된 뒤에 가로챈 결과를 재전송하는 일을 막습니다). 이미 저장된 스캔을 다시 보내는 재시도에는
전처럼 정상 응답을 줍니다. 프로파일이 여럿인 결과는 모든 프로파일에서 더 새로워야 합니다. 서로 다른 프로파일의 스캔은 겹쳐서 돌아도 되고
어느 쪽이 먼저 도착해도 됩니다. 단, 나중에 도착한 스캔이 다른 스캔보다 한 시간 넘게 먼저 시작했으면 거부합니다. 시계가 몇 분 빠르게 간 호스트는 실제 시간이 따라올 때까지 기다려야 합니다(서버는 최대
5분 앞선 시작 시각까지 받습니다). 같은 프로파일의 더 새로운 스캔 뒤로 밀린 스캔은 더 이상 받지 않습니다.

기계를 다시 설치하는 등 키를 일부러 바꿨다면 `vmsctl server host reset-key ID --key <새 공개키>`로 등록된 키를
즉시 바꿉니다. `--key` 없이 실행하면 등록된 키를 잊고, 다음 서명된 결과가 키를 등록할 때까지는 서명 없는 결과도
받습니다. 이전 키에 묶인 토큰(`--key`)은 계속 이전 키를 요구하므로 그 호스트의 토큰을 새로 발급하세요. 다른
사용자가 읽을 수 있는 키 파일은 거부합니다.

## 지켜 주지 못하는 것

서버는 결과를 저장해 둘 뿐, 그 내용이 진짜임을 보증해 주지는 않습니다. 데이터베이스를 장악한 사람은 보이는 내용을 바꿀 수 있고, 저장된
결과와 서명과 키를 한꺼번에 바꿔치기할 수도 있습니다. 이를 알아채려면 키 지문(`vmsctl server host list`)과
감사 해시(`vmsctl server verify`)의 사본을 다른 곳에 보관하세요. 토큰을 도난당하면 그 토큰이 묶인 호스트의
결과를 위조해 보낼 수 있습니다(그 호스트가 서명하지 않는 경우). 호스트 자신의 키를 도난당했다면 그 호스트의
이름으로 무엇이든 서명할 수 있습니다.

## 알림

호스트가 나빠졌거나 보고를 멈추면 서버가 웹훅으로 이벤트를 보내게 할 수 있습니다.

```sh
echo -n "a long random secret" > webhook.secret && chmod 600 webhook.secret
VMSCTL_WEBHOOK_URL=https://hooks.example.com/services/XXX \
  vmsctl server run --webhook-secret-file webhook.secret --stale-after 72h
```

- `regression`: 같은 프로파일로 한 직전 스캔에는 없던 FAIL이나 ERROR 점검 항목이 생긴 결과입니다. 해당 점검 항목(프로파일, ID, 제목,
  심각도, 이전 상태와 새 상태)을 최대 20개까지 담습니다. 결과가 도착했을 때 [서버에 등록한 예외](#서버에-등록하는-예외)가
  적용되던 점검 항목은 알리지 않습니다.
- `stale`: `--stale-after`(기본 7일) 동안 어떤 프로파일로도 보고하지 않은 호스트입니다. 그 호스트의 최신 스캔마다 한 번씩
  보냅니다.
- `waiver`: 서버에 예외가 등록되거나, 취소되거나, 기간이 끝났을 때(`action`: `created`, `revoked`, `expired`) 보냅니다. 한꺼번에 처리한
  예외는 개수와 관계없이 이벤트 하나로 보냅니다. 함께 등록한 예외, 함께 취소한 예외, 함께 등록했고 같은 날 끝난 예외가 각각 이벤트 하나입니다.
  예외를 새 예외로 바꾸면 `created`와 `revoked`가 하나씩 갑니다. `text` 줄에는 이유를 넣지 않습니다. 필드는 [아래](#waiver-이벤트)에 있습니다.

본문은 JSON이고 `text` 줄이 들어 있어서 Slack, Mattermost, Discord의 Slack 호환 엔드포인트에 그대로 표시됩니다
(`--webhook-lang ko`나 `VMSCTL_LANG=ko`를 주면 이 줄이 한국어로 나옵니다).
점검 항목 ID와 상태만 담고 근거는 절대 담지 않습니다. `--public-url https://vmsctl.example.org:8443`(사람들이 여는 대시보드 주소)을 주면 이벤트에 대시보드에서 그 호스트를 여는 링크(호스트 목록이나 이미지 목록을 그 이름으로 검색한 화면. 여러 호스트의 예외이면 점검 항목 화면이나 호스트 목록)가 `url`과 `text` 줄 끝에 붙어, 채팅 서비스에서 눌러 열 수 있습니다. 대시보드는 그 주소의 루트에서 열려야 합니다. `--webhook-secret-file`을 주면 본문에 서명을 붙입니다.
`X-Hostlint-Signature-256: sha256=<본문의 HMAC-SHA256 16진수>` 형식입니다. URL은 https여야 하고(루프백 주소로
보낼 때만 http 허용), `--webhook-url`이나 `VMSCTL_WEBHOOK_URL`로 줍니다. 웹훅 URL은 비밀이고 로그에도 남기지
않으므로 환경 변수를 권장합니다. 리다이렉트는 따라가지 않습니다.

전달은 최소 한 번을 보장합니다. 웹훅이 2xx로 답할 때까지 30초마다 이벤트를 다시 보내고, 웹훅을 켜기 전에 있었던
일은(이미 보고를 멈춘 호스트 포함) 알리지 않습니다. 408과 429를 뺀 4xx 응답은 이 이벤트를 영구히 거절한다는
뜻이라서 로그에 남기고 버리므로, 뒤따르는 이벤트를 막지 않습니다. 모든 이벤트에는 `id`가 있고 `X-Hostlint-Delivery`
헤더로도 보내며, 같은 이벤트를 다시 보낼 때도 값이 같습니다. 중복을 걸러 내는 데 쓰세요. 같은 프로파일로 한 직전 스캔에
없던 점검 항목(새 규칙이나 처음 쓴 프로파일)은 악화로 알리지 않습니다.

서버 로그에 `background work panicked`라는 줄이 있으면 vmsctl의 버그입니다. 그 줄의 `at` 값과 함께 이슈로 알려 주세요. `at`에는
vmsctl 코드의 위치만 있고 호스트에서 온 값은 없습니다. 서버는 멈추지 않고, 실패한 작업은 다음 차례에 다시 실행합니다.
`work=webhook`이면 30초 뒤에 다시 시도하는데, 이 줄이 계속 나오는 동안에는 이벤트가 전달되지 않을 수 있습니다. 데이터베이스 연결까지
끊긴 경우에만 그 내용을 오류로 남기고 서버가 종료되며, 위의 유닛을 쓰면 systemd가 다시 시작합니다.

### `waiver` 이벤트

```json
{
  "id": "waiver-created-2026-12-21T10:15:00.123456789Z-41", "event": "waiver", "action": "created",
  "text": "vmsctl: 호스트 120대(web-001, web-002, web-003, ...)의 U-01 (kisa-2026) 항목에 2027-03-31까지 예외 120건을 등록했습니다",
  "at": "2026-12-21T10:15:12.004518822Z", "host": "", "hostId": "", "total": 120,
  "waiver": {
    "batch": "3f9c2a7be1d04458", "profile": "kisa-2026", "control": "U-01", "revision": 3,
    "reason": "보안팀 승인(SEC-142)", "expires": "2027-03-31",
    "createdAt": "2026-12-21T10:15:00.123456789Z", "createdBy": {"kind": "token", "id": 9, "name": "kim"}
  },
  "waivers": [
    {"id": 41, "asset": {"id": 4, "name": "web-001", "hostId": "8c1f...", "kind": "host"}},
    {"id": 42, "asset": {"id": 5, "name": "web-002", "hostId": "02ab...", "kind": "host"}}
  ]
}
```

- `total`은 예외의 개수입니다. `waivers`에는 100개까지만 나오고, 함께 등록한 예외 전체는 `GET /api/v1/waivers?batch=`로 볼 수 있습니다.
- `waiver`에는 모든 예외에 공통인 값이 `GET /api/v1/waivers`와 같은 필드 이름으로 들어 있습니다. `waivers`의 항목에는 나머지, 즉 `id`와
  `asset`(항상 있음), 그리고 예외마다 다른 값(예: `control`, `revision`)이 들어 있습니다. `waiver`와 항목을 합치면 예외 하나의 전체 내용이 됩니다.
- `host`와 `hostId`는 모든 예외가 같은 호스트(또는 이미지)의 것일 때만 채워지고, 아니면 비어 있습니다.
- `expired`의 `reopened`는 예외가 끝나 점검 항목이 다시 `FAIL`이나 `MANUAL`로 나오는 예외의 개수입니다(없으면 필드가 빠집니다). 이런
  예외가 `waivers`의 앞쪽에 나오고, 지금 상태가 `status`에 있습니다.
- `id`는 같은 이벤트를 다시 보낼 때 그대로이고, 다른 이벤트와 겹치지 않습니다. 이벤트는 통째로 전달되거나 거절됩니다. 예외 단위로 중복을 가리려면
  `action`과 항목의 `id`를 함께 쓰세요. 예외 하나의 등록은 한 번, 취소나 만료도 많아야 한 번입니다.

## 호스트 관리

```sh
vmsctl server host list   --db server.db
vmsctl server host delete --db server.db 4 --yes
```

이미 아는 호스트 이름에는 두 번째 호스트 ID를 주지 않습니다. 다시 설치해서 호스트 ID가 바뀐 머신은 거부되고,
응답에 그 이유가 적힙니다. 이전 호스트와 그 호스트에서 받은 모든 것을 삭제하면(먼저 백업하세요) 같은 이름으로
다시 시작할 수 있습니다. 삭제는 감사 기록에 남습니다. 그 호스트의 [예외](#서버에-등록하는-예외)는 함께 취소되며, 새로
등록되는 호스트로 넘어가지 않습니다. 목록에 나오는 호스트 번호는 그 호스트를 삭제한
뒤에도 다른 호스트에 다시 주지 않고, 저장된 결과의 번호(`GET /api/v1/scans/ID`)도 다른 결과에 다시 주지
않습니다. 다만 백업을 복원하면(업그레이드 전에 만든 백업으로 되돌릴 때도) 백업 이후에 붙은 번호가 다시 쓰일 수
있습니다. 그러면 저장해 둔 링크나 스크립트에 적힌 번호가 다른 호스트나 결과를 가리킬 수 있습니다.

### 한 프로파일의 결과만 삭제하기

어떤 프로파일로 더 이상 스캔하지 않는 호스트에도 그 프로파일의 마지막 결과는 남아 있고, 그 프로파일의 집계에도 계속 들어갑니다. 관리자는 호스트의
나머지는 그대로 두고 그 프로파일의 결과만 삭제할 수 있습니다([ADR 0028](adr/0028-the-latest-result-of-each-profile.md)).

- **대시보드:** 호스트 화면의 *자세한 정보*에 프로파일별 결과가 나옵니다. 최신 스캔에 쓰지 않은 프로파일 옆에 *결과 삭제*가 있고, 누르면 무엇이
  삭제되는지 알려 준 뒤 한 번 더 확인합니다.
- **API:** `admin` 토큰으로 `POST /api/v1/hosts/ID/profiles/delete`에 `{"profile": "essentials"}`를 보냅니다. 응답에는 삭제한 스캔의 수(`scans`),
  다른 프로파일의 결과가 있어 남긴 스캔의 수(`kept`), 취소한 예외의 수(`waivers`)가 있습니다.
- **서버가 있는 머신:** `vmsctl server host delete --db server.db 4 --profile essentials --yes`

되돌릴 수 없으니 먼저 백업하세요. 삭제하면 다음과 같이 됩니다.

- **최신 스캔에 쓴 프로파일은 삭제할 수 없습니다**(API는 409로 응답). 다음 스캔에서 다시 생기기 때문입니다. 스캔 일정을 먼저 바꾸고, 그 프로파일
  없이 한 번 스캔한 뒤에 삭제하세요. 서버는 스캔 일정을 알지 못합니다. 따로 예약해 스캔하는 프로파일은 두 스캔 사이에 삭제할 수 있지만, 다음 스캔 때
  결과가 다시 생기고 이력과 예외는 돌아오지 않습니다. 마지막 결과가 7일이 지나지 않았으면 대시보드가 경고합니다.
- 그 프로파일의 결과만 있는 스캔은 삭제됩니다. **다른 프로파일의 결과가 함께 든 스캔은 남습니다.** 호스트가 보낸 문서이고 서명되어 있을 수 있어서
  일부만 잘라내지 않습니다. 이 스캔은 화면, 표, 추이, 웹훅 이벤트 어디에서도 삭제한 프로파일의 결과로 집계되지 않습니다. 다만
  `GET /api/v1/scans/ID`와 CSV, 두 스캔의 비교에는 문서에 든 내용이 모두 나옵니다. 문서까지 없애려면 오래된 결과를 정리하거나(`server prune`.
  남은 프로파일마다 최신 스캔은 항상 남습니다) 호스트를 삭제하세요.
- 이 호스트에 등록한 그 프로파일의 [예외](#서버에-등록하는-예외)는 취소됩니다.
- 누가 삭제했는지, 언제 시작한 스캔까지 삭제했는지가 감사 테이블에 남습니다. 그 시각까지 시작한 그 프로파일의 결과는 서명이 있든 없든 다시 받지
  않습니다. 그 뒤에 시작한 스캔의 결과는 받고, 이때부터 그 프로파일의 결과가 새로 쌓입니다.
- `vmsctl server verify`는 감사 테이블에서 삭제 기록을 읽습니다. 남은 문서와 화면에 나오는 내용이 그 밖에 다르면 전처럼 찾아냅니다.

## 토큰 관리

```sh
vmsctl server token list   --db server.db
vmsctl server token revoke --db server.db 3
vmsctl server token create --db server.db --name ci --any-host --expires-in 2160h
vmsctl server token create --db server.db --name ops --scope operator --any-host   # 조회도 하고, 에이전트에게 스캔도 요청합니다
vmsctl server token create --db server.db --name kim --scope admin                 # operator의 권한에 더해 예외를 등록·취소하고 한 프로파일의 결과를 삭제합니다
```

| 범위 | 결과 보내기 | 조회 | 에이전트에 스캔 요청 | [예외](#서버에-등록하는-예외) 등록·취소 | [한 프로파일의 결과](#한-프로파일의-결과만-삭제하기) 삭제 |
|---|---|---|---|---|---|
| `ingest` | 예 | | | | |
| `api` | | 예 | | | |
| `operator` | | 예 | 예 | | |
| `admin` | | 예 | 예 | 예 | 예 |

admin 토큰은 관리자마다 하나씩 만들어 주세요. 예외와 감사 기록에는 토큰의 이름이 남기 때문에, 여러 사람이 함께 쓰는 토큰이나
[프록시](#회사-계정으로-로그인하기)가 모두에게 붙여 주는 토큰으로는 누가 했는지 알 수 없습니다. 토큰과 호스트, 오래된 결과의 정리는
서버가 있는 머신에서만 관리합니다. 어떤 토큰으로도 다른 토큰을 만들거나 호스트를 통째로 삭제할 수 없습니다.
