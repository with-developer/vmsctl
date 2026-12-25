<!-- translated from docs/stig.md @ 22a59f8 -->
# DISA STIG 프로파일 (Ubuntu 22.04, RHEL 9)

vmsctl에서 미국 기준을 다루는 프로파일은 미 국방부가 DISA를 통해 공개하는
Security Technical Implementation Guide([STIG](https://public.cyber.mil/stigs/))의 점검 항목으로 호스트를 점검합니다.

| 프로파일 | STIG | 점검하는 항목 | 대상 |
|---|---|---|---|
| `stig-ubuntu2204` | Canonical Ubuntu 22.04 LTS, V2R10 | 191개 중 76개 | Ubuntu 22.04 |
| `stig-rhel9` | Red Hat Enterprise Linux 9, V2R10 | 445개 중 164개 | RHEL 9, Rocky Linux 9, AlmaLinux 9 |

```sh
sudo vmsctl scan --profile stig-ubuntu2204
sudo vmsctl scan --profile stig-rhel9
vmsctl explain UBTU-22-255040          # 점검 항목이 무엇을 보고, 왜 중요하고, 어떻게 고치는지
```

**두 프로파일 모두 STIG 전체를 평가하는 것이 아닙니다.** 프로파일을 통과했다는 것은 그 안의 항목이 통과했다는 뜻이지, 호스트가 STIG를
충족한다는 뜻이 아닙니다. 아래에서는 Ubuntu 22.04를 먼저 다루고, [RHEL 9](#rhel-9)는 끝에서 다룹니다.

## Ubuntu 22.04 프로파일이 점검하는 것과 점검하지 않는 것

V2R10의 점검 항목 191개 중 vmsctl이 판정할 수 있는 76개만 담았고, 나머지 115개는
아무것도 말하지 않습니다. 시스템 호출 감사 규칙, 시스템 명령과 라이브러리의 소유자·권한, 스마트 카드와 PKI, FIPS, 부트로더 비밀번호, 그래픽 세션,
`sudo` 정책의 세부 사항, 계정 잠금을 비롯한 PAM 설정은 아직 점검하지 않습니다. 이 프로파일을 통과했다는 것은 그 76개가 통과했다는
뜻이지, 호스트가 STIG를 충족한다는 뜻이 아닙니다. 평가에는 STIG의 SCAP 콘텐츠나 체크리스트를 쓰고, 이 프로파일은 점검하는 범위에
대해 항목마다 근거와 함께 결과를 보는 데 쓰세요.

| 영역 | 점검 항목 |
|---|---|
| 부팅과 커널 | `UBTU-22-211015`(Ctrl-Alt-Delete 마스크), `UBTU-22-213010`(커널 로그), `UBTU-22-213020`(ASLR), `UBTU-22-253010`(SYN 쿠키) |
| 패키지 | 설치되어 있어야 함: `215010`(libpam-pwquality), `215015`(chrony), `251010`(ufw), `255010`(openssh-server), `431010`(apparmor), `653010`(auditd). 설치되어 있지 않아야 함: `215020`(systemd-timesyncd), `215025`(ntp), `215030`(rsh-server), `215035`(telnetd, telnetd-ssl, inetutils-telnetd), `215040`(nfs-kernel-server) |
| 방화벽 | `251015`, `251020`(ufw가 켜져 있고, 유닛이 부팅할 때 시작하고, ufw를 켠 뒤에 유닛이 시작됨) |
| SSH | `255015`(서비스가 실행 중이고 부팅할 때 시작), `255025`(빈 비밀번호와 사용자 환경 변수 금지), `255030`, `255035`(응답 없는 연결 정리: 10분 안에 확인하고 한 번 응답이 없으면 끊음), `255040`(X11 포워딩 금지) |
| 감사 규칙 | 명령: `654010`, `654015`, `654020`, `654025`, `654030`, `654035`, `654040`(apparmor_parser, chacl, chage, chcon, chfn, chsh, crontab), `654050`, `654065`, `654070`, `654075`, `654080`, `654085`, `654090`, `654095`, `654100`, `654105`, `654110`, `654115`, `654120`, `654125`(gpasswd, mount, newgrp, pam_timestamp_check, passwd, setfacl, ssh-agent, ssh-keysign, su, sudo, sudoedit, umount, unix_update, usermod). `-w`로 감시하는 프로그램: `654045`(fdisk), `654055`(kmod), `654060`(modprobe). 파일: `654130`, `654135`, `654140`, `654145`, `654150`(group, gshadow, opasswd, passwd, shadow), `654190`, `654195`, `654200`, `654205`, `654210`, `654215`(저널, btmp, wtmp, utmp, faillog, lastlog), `654220`, `654225`(sudoers, sudoers.d), `654235`(sudo.log) |
| 계정과 비밀번호 | `411010`(root 잠금), `411015`(고유한 UID), `411025`(최소 사용 기간 1일), `411030`(최대 사용 기간 180일), `412030`(유휴 셸 15분), `412035`(`UMASK 077`), `611010`, `611015`, `611020`, `611025`(대문자, 소문자, 숫자, 특수문자), `611030`(사전 단어 검사), `611035`(15자), `611040`(8자 이상 변경), `611055`(pam_unix: SHA-512, 10만 번 반복), `611065`(/etc/shadow와 /etc/passwd에서 빈 비밀번호 금지), `611070`(login.defs: SHA-512) |

(점검 항목 ID는 `UBTU-22-` 뒤에 번호가 붙은 것입니다.)

## Ubuntu 22.04의 점검 항목을 어떻게 연결하나

점검은 STIG의 점검 내용이 요구하는 것과 같거나 그보다 엄격하게 판정할 때만 점검 항목에 연결하고, STIG가 숫자를 정해 둔 곳(180일, 15자, 900초)에는 그 숫자를
매개변수로 넣습니다. 더 느슨한 점검을 연결하면 호스트가 실제로는 실패하는 항목을 통과할 수 있는데, vmsctl은 그렇게 하지 않습니다.
예를 들어 STIG는 `ENCRYPT_METHOD SHA512`를 요구하는데 `accounts.password-hash-method`는 SHA-256과 yescrypt도 받아들이므로,
`UBTU-22-611070`에는 그 점검을 쓰지 않습니다. 패키지, 유닛, 설정, 숫자가 필요한 항목에는 그 값을 매개변수로 받는 작은 범용 점검
(`packages.installed`, `packages.absent`, `services.unit-active`, `services.unit-masked`, `sysctl.saved-parameter`, `ssh.setting`,
`accounts.pwquality-file-setting`, `accounts.login-defs-setting`, `accounts.pam-unix-hash`)을 쓰고, 어느 값인지는 프로파일이 정합니다.

**동작만이 아니라 파일의 줄도 봅니다.** 이 STIG에는 기본값이 맞더라도 줄이 없거나, 주석으로 되어 있거나, 서로 다른 줄이 있으면 지적 사항으로 보는 항목이
많습니다. vmsctl도 그런 경우 실패로 보므로, 기본 상태의 Ubuntu 22.04는 충족하는 것처럼 보이는 항목에서도 실패합니다.

- `UBTU-22-255025`~`255040`: sshd_config나 그 파일이 포함하는 파일의 줄이 키워드를 직접 정해야 합니다. `Match` 블록이 다른 값을 정하면 실패하고, 서버가 쓰지
  않는 줄이라도 값이 다르면 실패합니다. Ubuntu의 sshd_config에는 `X11Forwarding yes`가 들어 있으므로, `255040`을 충족하려면 sshd_config.d에 `no`를 넣는 것만으로는
  부족하고 그 `yes`를 지워야 합니다.
- `UBTU-22-213010`, `UBTU-22-253010`: 커널의 값이 맞아야 하고, sysctl.d의 파일이나 /etc/sysctl.conf에도 그 값이 있어야 합니다. 그 매개변수를 정하는 줄은 다른
  파일에 가려진 파일의 줄까지 모두 같은 값이어야 하고, 그중 하나는 부팅할 때 실제로 적용되어야 합니다. `213020`(ASLR)은 줄이 없어도 됩니다.
- `UBTU-22-611010`~`611040`: 설정이 /etc/security/pwquality.conf에 있어야 합니다. libpwquality가 읽는 pwquality.conf.d의 파일과 PAM 줄의 옵션은 인정하지 않습니다.
- `UBTU-22-412030`: 로그인 셸에 적용되는 `TMOUT`을 /etc/bash.bashrc나 /etc/profile.d의 파일이 정해야 합니다.

**ufw.** STIG는 `251015`와 `251020` 모두에서 `ufw status`가 `Status: active`를 출력하기를 요구합니다. vmsctl은 이 명령을 실행하지 않고 커널에 적용된 규칙도 읽지 않습니다.
ufw가 꺼져 있거나, 설치되어 있지 않거나, 부팅할 때 시작하지 않으면 두 항목 모두 실패합니다. 유닛도 활성 상태이고 /etc/ufw/ufw.conf를 마지막으로 바꾼 뒤에 시작했으면 통과합니다. 그
밖에는 `MANUAL`입니다. `systemctl stop ufw`로 규칙이 사라졌거나, 파일을 직접 고친 뒤 아직 규칙을 불러오지 않았거나, 이 파일을 다시 쓰는 `ufw enable`이나 `ufw reload`가 유닛을 시작하지 않고 규칙을 불러온 경우입니다. 어느
쪽인지는 `ufw status`로 알 수 있고, `systemctl restart ufw`를 실행하거나 재부팅하면 해결됩니다. ufw가 켜져 있는 동안 다른 프로그램이 규칙을 지운 것은 찾지 못합니다.

점검 항목 ID와 중요도(CAT I은 `high`, CAT II는 `medium`, CAT III은 `low`)는 STIG의 것이며 STIG는 미국 정부 저작물입니다. 제목은
vmsctl이 직접 짧게 쓴 것입니다. 연결은 [ComplianceAsCode](https://github.com/ComplianceAsCode/content)가 이 STIG에 대해 공개한
점검 항목 목록을 기준으로, 항목마다 V2R10(2026년 9월 30일)의 점검 내용과 대조해서 만들었습니다. 이 프로파일은 대상 시스템을 스스로 밝힙니다(`os: [ubuntu-22.04]`). 다른 호스트에서는 모든 점검 항목이 이유와 함께
`NOT_APPLICABLE`입니다. Ubuntu 22.04용으로 쓴 기준은 다른 시스템에 대해 참인 말을 하지 못하기 때문입니다.

점검 항목 두 개는 STIG의 점검 내용처럼 /etc/login.defs만 보며, 제목도 그렇게 붙였습니다. `UBTU-22-412035`(`UMASK 077`)는 자기 이름의
기본 그룹을 가진 사용자의 umask까지 판정하지 않습니다. Ubuntu 기본값인 `USERGROUPS_ENAB yes`에서는 login과 pam_umask가 그 그룹에 소유자와
같은 권한을 주기 때문입니다(077이 007이 됩니다). `UBTU-22-611070`(`ENCRYPT_METHOD SHA512`)은 useradd, chpasswd 같은 shadow-utils 도구에
해당하고 `passwd`에는 해당하지 않습니다. `passwd`는 pam_unix 줄의 옵션으로 해시하며(기본 Ubuntu 22.04에서는 yescrypt), 이는
`UBTU-22-611055`가 다루는 내용입니다. 그래서 기본 상태의 호스트는 611070은 통과하고 611055는 실패합니다.

`UBTU-22-411030`은 V2R8까지 60일이었고 V2R10에서는 180일입니다. 점검 내용에는 180보다 *작은* 값이 지적 사항이라고 되어 있는데, 최대 180일이라는 제목과도, 1~180을
받아들이는 DISA의 SCAP 콘텐츠와도 맞지 않습니다. vmsctl은 SCAP 콘텐츠와 같게 판정합니다.

일부 연결은 STIG보다 엄격합니다. `UBTU-22-255035`는 서버가 한 번도 확인하지 않는 `ClientAliveInterval 0`을 실패로 봅니다. (응답 없는 연결은
`255030`과 `255035`가 함께 맞아야 정리되지만, STIG처럼 항목마다 자기 줄만 봅니다.) 호스트가 다른 SSH 서버도 시작하면 SSH 항목은 `MANUAL`입니다. 비밀번호 품질
항목(`611010`~`611040`)은 pam_pwquality가 password 스택에 없거나 경고만 할 때, 그리고 PAM 줄의 옵션이 파일의 설정을 대신할 때도 실패로 봅니다.
`UBTU-22-611035`가 함께 쓰는 `accounts.password-min-length`는 양수 `dcredit`,
`ucredit` 크레딧을 `minlen`에서 빼므로, `minlen = 15`에 양수 크레딧을 함께 설정한 호스트는 STIG라면 통과시킬 것을 실패로 볼 수 있습니다.
`accounts.password-max-age`는 0 이하의 값도 실패로 봅니다. `UBTU-22-611065`는 /etc/passwd의 비밀번호 필드가 비어
있어도 실패로 봅니다. 이때는 /etc/shadow의 내용과 관계없이 `su`가 비밀번호를 묻지 않기 때문입니다(STIG는 /etc/shadow만 확인합니다). `UBTU-22-611055`는 /etc/pam.d/common-password에서 passwd 스택이 실제로
실행하는 pam_unix 줄을 읽습니다. 그 줄의 마지막 해시 옵션이 `sha512`여야 하고(같은 줄 뒤쪽에 `yescrypt`가 있으면 pam_unix는 그것을 쓰지만
STIG의 `grep`은 `sha512`를 찾아냅니다), 그 줄에 `rounds=`가 100000 이상으로 있어야 합니다. STIG의 점검처럼 그 줄을 읽으므로, pam_unix가
login.defs의 `SHA_CRYPT_MAX_ROUNDS`에서 가져올 반복 횟수는 인정하지 않습니다. 스택에서 둘 다 실행되는 pam_unix 줄이 서로 다른 옵션을 가지면
결과는 `ERROR`입니다. 감사 규칙은 실행 중인 커널이 아니라 호스트가 부팅할 때 불러오는 파일에서 읽습니다. 부팅한 뒤 `auditctl`로 추가한 규칙은 보이지 않고,
vmsctl이 읽을 수 없는 줄이 있으면 결과는 `ERROR`이며 통과로 처리하지 않습니다. `auditctl`이 모르는 이름이라 거기서 멈출 수 있는 줄도 마찬가지입니다. 예를 들어 arm64에서 `arch=b64`에 `-S chown`을 쓰면 그 기계에는 없는 시스템 호출입니다. `openat2`처럼 audit 2.8 뒤에 생긴 이름은 호스트의 libaudit에 있는지 확인합니다. `-r`로 초당 한도를 두면 넘치는 기록이 사라지므로 이때도 `ERROR`입니다. 읽는 파일은 `/etc/audit/rules.d/*.rules`이고,
`auditd.service`가 시작할 때 실행하는 `augenrules --load`와 같은 방식으로 합칩니다(어느 파일에 있든 `-D`는 맨 앞, 마지막 `-e`는 맨 뒤).
`/etc/audit/audit.rules`에만 있는 규칙은 rules.d가 없거나 유닛이 augenrules 대신 `auditctl -R`을 실행할 때만 인정합니다. `auditctl`은
불러올 수 없는 규칙을 만나면 거기서 멈추므로 그 뒤의 규칙은 인정하지 않습니다. 이미 있는 규칙과 같은 규칙, 없는 디렉터리 안의 경로에 대한 규칙이
그런 경우이며, 앞에 `-i`나 `-c`가 있으면 멈추지 않습니다. 멈춘 규칙은 증거의 `audit.stopped`에 나옵니다. 규칙과 상관없이
실패로 보는 경우는 auditd가 설치되어 있지 않거나 부팅할 때 시작되지 않을 때(`auditd.service`가 활성화되어 있지 않거나 마스크됨), `audit.rules`의
소유자가 root가 아니거나 누구나 쓸 수 있어 `auditctl`이 거부할 때(Ubuntu 22.04처럼 audit 3.0 이하), 커널이 `audit=0`으로 실행 중일 때, 파일에 `-e 0`이나
`-a task,never`가 있을 때입니다. 유닛이나 init 스크립트가 다른 방식으로 규칙을 불러오거나 바꾸면 결과는 `ERROR`입니다. `auditd.conf`에
`local_events = no`나 `write_logs = no`가 있거나 auditd가 시작하지 못할 수 있는 설정이 있을 때도 `ERROR`입니다. `arch=b32`나 `arch=b64`가 있는 규칙은 둘 다
있어야 인정합니다. STIG가 명령과 파일에 대해 정한 규칙에는 `arch`가 없고, 그런 규칙은 양쪽 모두에 적용됩니다.
명령 규칙은 STIG가 정한 형태(`-a always,exit -F path=... -F perm=x -F auid>=1000 -F auid!=unset`)일 때만 인정하고, 경로도 STIG의
경로(`/usr/bin/su`가 아니라 `/bin/su`)여야 합니다. 사용자, 종료 코드, 성공 여부 같은 다른 필터로 범위가 좁아진 규칙은 인정하지 않고, 경로에
대한 `never` 규칙이 있으면 그 경로를 빼며(같은 파일의 다른 이름으로 적은 것도 해당합니다. 예: `/bin/su`에 대한 `/usr/bin/su`), 경로를 지정하지 않는 `never` 규칙이 있으면 결과는 `ERROR`입니다. 디렉터리에 건 규칙은 그
디렉터리에만 해당합니다. 점검이 갖춰지는 대로 항목을 늘립니다(남은 가장 큰 묶음은 시스템 호출 감사 규칙입니다).

이 프로파일은 systemd가 실행 중인 Ubuntu 22.04.5에서 설치 직후 상태와, STIG대로 고치고 ufw를 다시 시작한 상태를 STIG의 점검 명령과 76개 항목 모두 비교했고(감사 규칙은 규칙 파일과 비교했습니다.
`auditctl -l`에는 기계의 감사 시스템이 필요하기 때문입니다), 고친 상태에서 설정을 하나씩 되돌리며 확인했습니다.

## RHEL 9

`stig-rhel9`에는 2026년 9월 30일에 나온 V2R10의 점검 항목 445개 중 vmsctl이 지금 읽는 정보로 판정할 수 있는 164개가 있습니다. 나머지 281개는
아무것도 말하지 않습니다. 마운트 옵션과 별도 파일 시스템, 시스템 파일·명령·라이브러리의 소유자와 권한, FIPS와 암호화 정책, 시스템 호출 감사 규칙,
auditd.conf, sudo 정책의 세부 사항, 커널 모듈, 부트로더, 그래픽 세션, 스마트카드와 SSSD는 아직 점검하지 않습니다. 점검 항목 ID와 중요도, 점검
내용은 DISA가 공개한 STIG의 것이고, [ComplianceAsCode](https://github.com/ComplianceAsCode/content)가 이 STIG에 대해 공개한 점검 항목 목록과도
대조했습니다. 제목은 vmsctl이 직접 쓴 것입니다.

| 영역 | 점검 항목 |
|---|---|
| 패키지 | 설치되어 있어야 함: `215010`, `215075`, `215080`, `215085`, `215090`, `215095`, `215100`, `215101`, `251010`, `252010`, `255010`, `255020`, `431025`, `431030`, `432010`, `433010`, `611175`, `611185`, `651010`, `652010`, `652015`, `653010`, `653130`(firewalld, chrony, fapolicyd, aide, rsyslog, audit 등). 설치되어 있지 않아야 함: `215015`, `215020`, `215025`, `215040`, `215045`, `215050`, `215055`, `215060`, `215070`(vsftpd, sendmail, nfs-utils, telnet-server, gssproxy, iprutils, tuned, tftp-server, X 서버) |
| 서비스 | 실행 중이고 부팅할 때 시작: `211040`, `251015`, `252015`, `255015`, `433015`, `611180`, `652020`, `653015`(저널, firewalld, chronyd, sshd, fapolicyd, pcscd, rsyslog, auditd). 마스크: `211050`, `211055`, `213100`, `213115`(Ctrl-Alt-Delete, 디버그 셸, systemd의 코어 덤프, kdump). 시작하지 않음: `231040`(autofs) |
| 커널 매개변수 | `213010`~`213040`, `213075`, `213080`, `213105`, `251045`, `253010`~`253075`, `254010`~`254040` |
| SSH | `255030`~`255050`, `255080`~`255100`, `255135`~`255165`, `255175` |
| 파일 | `232075`, `232130`, `232150`(/etc/passwd와 /etc/shadow), `431010`(SELinux 강제 모드) |
| 계정과 비밀번호 | `411010`, `411020`, `411030`, `411035`, `411065`, `411100`, `412050`, `412065`, `611075`, `611140`, `611155`. 로그인 실패 뒤 계정 잠금: `411075`~`411090`, `412045`. 새 비밀번호 규칙: `611060`~`611070`, `611090`~`611130` |
| 감사 규칙 | 명령: `654030`~`654060`, `654085`~`654095`, `654105`~`654200`. 파일: `654215`~`654245` |

(점검 항목 ID는 `RHEL-09-` 뒤에 번호가 붙은 것입니다. [프로파일 페이지](https://with-developer.github.io/vmsctl/stig/rhel9/)(영어)에서 항목마다
무엇을 보는지 모두 볼 수 있습니다.)

**재빌드 배포판.** DISA는 이 STIG를 RHEL 9용으로만 썼습니다. 이 프로파일은 Rocky Linux 9와 AlmaLinux 9에도 적용됩니다. 두 배포판은 패키지, 경로,
기본값, 유닛이 RHEL과 같아서 같은 설정을 같은 방법으로 읽으며, 점검 항목이 이름을 든 패키지도 모두 있습니다. 다만 재빌드의 결과는 호스트가 어떻게
설정되어 있는지를 보여 줄 뿐이고, 그 배포판의 STIG를 충족한다는 뜻은 아닙니다. 그런 STIG는 없기 때문입니다. `215010`(subscription-manager)은 구독이
없는 호스트에서는 의미가 거의 없으니 [예외](configuration.ko.md#예외waiver)로 기록하세요. 다른 호스트에서는 모든 점검 항목이 `NOT_APPLICABLE`입니다.

**같은 원칙.** 점검은 STIG의 점검 내용이 요구하는 것과 같거나 그보다 엄격하게 판정할 때만 연결하고, 더 느슨하면 연결하지 않습니다. 이 STIG에는 설정이
파일에 적혀 있기를 요구하는 항목이 많습니다. 기본값이 맞더라도 줄이 없거나 주석으로 되어 있으면 지적 사항입니다. 그래서 `ssh.setting`,
`accounts.lockout-setting`, `accounts.pwquality-file-setting`은 기본값을 인정하지 않습니다. 가장 가까운 점검이 STIG보다 느슨한 항목은 뺐습니다. 예를 들면
`611010`(pwquality.conf의 `retry`: Enterprise Linux가 기본으로 넣는 PAM 줄의 옵션이 파일의 값을 대신합니다), `412035`(`TMOUT`: 지금 있는 점검은
/etc/bashrc에 있어도 인정합니다), `213070`(ASLR: STIG는 sysctl 파일에도 줄이 있기를 요구합니다), `232250`과 `232255`(소유자나 그룹이 없는 파일:
vmsctl은 /var/lib/containers 같은 컨테이너 엔진의 저장소를 보지 않습니다)입니다.

**문서로 남긴 예외.** STIG는 몇몇 항목에서 필요하다는 것을 ISSO와 문서로 남겼으면 금지한 것을 받아들입니다(금지한 패키지, 코어 덤프, X11 포워딩,
GSSAPI). vmsctl은 그런 문서를 볼 수 없으므로, 예외로 이유를 기록할 때까지 항목은 실패합니다. `255035`에서 다른 다중 인증을 쓰거나, `411085`에서 계정
잠금을 중앙에서 관리하거나, `net.ipv6.conf.all.disable_ipv6`로 IPv6를 꺼서 `254010`~`254040`이 필요 없는 것처럼, 스캔으로는 알 수 없는 이유로 항목이 해당하지 않는 경우에도 예외를 쓰세요.

**STIG보다 엄격한 것:**

- 서비스는 실행 중일 뿐 아니라 활성화되어 있어야 합니다. 재부팅한 뒤에도 실행되어야 하기 때문입니다(`services.unit-active`). 마운트한 루트에서는
  실행 중인 것이 없으므로 활성화만 확인합니다.
- `213115`(kdump)와 `213100`은 유닛이 없거나 `213040`으로 이미 코어 덤프를 끈 경우에도 유닛이 마스크되어 있기를 요구합니다.
- SSH 항목은 `Match` 블록이 일부 사용자에게 다른 값을 정해도 실패합니다. 호스트가 다른 SSH 서버(dropbear)를 시작하면 `MANUAL`이고, 그 서버의 설정은
  사람이 확인해야 합니다. 파일의 줄을 대신하는 서버 명령줄의 옵션(`-o`)이 있으면 실패합니다. SSH 서버가 없으면 이 항목들은 해당하지 않고 `255010`이 실패합니다.
- 계정 잠금 항목은 faillock.conf에 줄이 있는지만 보지 않고, pam_faillock이 로그인과 SSH 서버의 PAM 스택에 있고 실제로 계정을 잠그는지도 확인합니다.
  파일의 설정을 대신하는 PAM 줄의 옵션이 있으면 실패합니다. 판정하는 것은 일반 계정의 잠금입니다. root만 pam_faillock을 건너뛰게 하는 줄은 찾지 못하며,
  `411080`은 STIG의 점검처럼 faillock.conf에 `even_deny_root`가 있다는 것만 뜻합니다. 비밀번호 항목도 pam_pwquality에 대해 같은 것을 확인하며, 크레딧이 0이거나
  `maxrepeat = 0`이면 실패합니다.
- `411030`은 모든 계정을, `411065`는 로그인 셸이 있는 모든 계정을 봅니다. 사람이 쓰는 계정만 보지 않습니다. `611155`는 /etc/passwd의 빈 필드도 찾습니다.
- `215060`은 보안 모드로 쓰는 TFTP 서버도 실패로 봅니다.

**STIG의 명령이 다른 결과를 보여 줄 수 있는 것:**

- SSH 설정 파일을 `grep`하면 모든 줄이 나오지만 sshd는 처음 나온 값을 씁니다. `/etc/ssh/sshd_config.d/50-redhat.conf`에는 `GSSAPIAuthentication yes`와
  `X11Forwarding yes`가 있습니다. 이보다 먼저 읽히는 파일(`00-stig.conf`)에 `no`가 있으면 서버는 그 값을 쓰므로 vmsctl은 `255135`와 `255155`를
  통과로 봅니다. 모든 줄을 따지는 평가자는 나머지 줄도 지우라고 할 수 있습니다.
- `411035`는 셸이 `/bin/sync`, `/sbin/halt`, `/sbin/shutdown`인 시스템 계정을 이름과 관계없이 통과로 봅니다. 명령 하나만 실행하고 대화형 셸을 주지 않기
  때문입니다. STIG의 명령은 이름이 sync, halt, shutdown인 계정만 제외합니다.
- `unlock_time = never`는 pam_faillock에서 0과 같으므로 `411090`을 통과합니다.
- 감사 규칙은 Ubuntu 프로파일처럼 호스트가 부팅할 때 불러오는 규칙이며, `auditctl -l`이 보여 주는 실행 중인 규칙이 아닙니다. 위에서 감사 규칙에 대해
  설명한 내용은 여기에도 해당하지만 경로는 다릅니다. RHEL의 STIG는 /usr 아래의 경로(`/usr/bin/su`)를 씁니다.
- 없는 커널 매개변수는 통과가 아니라 `ERROR`입니다. 부팅할 때 IPv6를 끈 호스트(`ipv6.disable=1`)의 `net.ipv6` 매개변수가 그렇습니다. vmsctl이 읽을 수
  없는 매개변수도 마찬가지이며, `net.core.bpf_jit_harden`은 root만 읽을 수 있습니다.

이 프로파일은 systemd가 실행되는 Rocky Linux 9.8에서, 설치한 그대로와 STIG대로 고친 뒤에, 점검 항목 133개를 STIG가 안내하는 확인 명령의 결과와
대조했습니다.
