<!-- translated from docs/images-and-snapshots.md @ b9e6b6fb -->
# 머신 이미지·스냅샷을 쓰기 전에 점검하기

머신 이미지(Packer 같은 도구로 만든 디스크 이미지, AMI, VM 템플릿)를 만드는 파이프라인은 이미지를 배포 대상으로 올리기 전에
점검할 수 있습니다. 컨테이너 이미지를 푸시하기 전에 점검하는 것([docs/images.ko.md](images.ko.md))과 같은 방식입니다. 이미지를
부팅하지 않고, 루트 파일시스템을 읽기 전용으로 마운트해서 `--root`로 점검합니다. 다른 호스트와 같은 방식으로 점검하되, 실행 중인
시스템이 아니어서 생기는 한계(아래 참고)가 있습니다.

이 문서의 명령은 Ubuntu 24.04(macOS의 Docker에서 권한 있는 컨테이너로 실행)와 vmsctl 0.49 환경에서, Ubuntu 24.04 루트 파일시스템이
든 파티션 하나짜리 raw 디스크 이미지를 대상으로 실제로 실행해 확인했습니다.

## 1. 이미지를 읽기 전용으로 마운트하기

raw 디스크 이미지(`disk.raw`)에는 파티션 테이블이 있고, 루트 파일시스템은 특정 위치(오프셋)에서 시작합니다. 시작 위치를 찾아 그
파티션을 읽기 전용으로 마운트하세요. `noload`는 ext4가 저널을 다시 적용하면서 이미지에 데이터를 쓰지 않도록 막습니다.

```sh
fdisk -l disk.raw
start=$(sfdisk --dump disk.raw | sed -n 's/.*start= *\([0-9]*\).*/\1/p' | head -1)
sudo mkdir -p /mnt/image
sudo mount -o ro,noload,loop,offset=$((start * 512)) disk.raw /mnt/image
```

```text
Device     Boot Start     End Sectors Size Id Type
disk.raw1        2048 4194303 4192256   2G 83 Linux
```

파티션이 여러 개인 디스크라면 루트 파일시스템이 든 파티션의 시작 위치를 쓰면 됩니다. udev가 있는 머신에서는
`losetup --find --show --read-only --partscan disk.raw`로 파티션마다 장치(`/dev/loop0p1` 등)를 만들어 쓸 수도 있습니다. 루트가
XFS라면 `noload` 대신 `-o ro,norecovery`를 쓰세요.

**클라우드 스냅샷**(AMI의 EBS 스냅샷, 다른 클라우드의 디스크 스냅샷)도 디스크로 만들고 나면 방법은 같습니다. 스냅샷으로 볼륨을
만들어 원래 머신이 아닌 빌드용 머신에 연결하고, 루트 파티션을 위와 같이 읽기 전용으로 마운트하세요. 연결한 디스크의 이름(예:
`/dev/nvme1n1p1`)을 그대로 쓰므로 루프 장치나 오프셋은 필요 없습니다. 끝나면 볼륨을 분리하고 삭제하세요.

## 2. 점검하기

```sh
sudo vmsctl scan --root /mnt/image --profile essentials --fail-on high
```

```text
vmsctl v0.49 · essentials · (no host name) (Ubuntu 24.04.5 LTS)
mounted root /mnt/image: live checks are not available

✗ FAIL   ES-07  Password hashes are protected [high]
    ✗ files.shadow-perms — /etc/shadow is owned by root and readable by root only
        /etc/shadow: root:shadow 0640 — mode 0640 exceeds 0400
...
essentials: 32 controls — 13 FAIL, 1 ERROR, 2 MANUAL, 7 PASS, 9 NOT_APPLICABLE
vmsctl: 5 control(s) failed or could not be checked at severity high or above
```

`--fail-on`에 지정한 심각도 이상의 점검 항목이 실패하거나 점검할 수 없으면 종료 코드는 1이고, 그 밖에는 0입니다. 종료 코드가
1이면 파이프라인 단계가 실패하고 이미지는 배포 대상으로 올라가지 않습니다. 기록용으로 결과를 남긴 뒤 마운트를 해제하세요.

```sh
sudo vmsctl scan --root /mnt/image --profile essentials --format json --output result.json --fail-on none
sudo umount /mnt/image
```

`--format sarif`는 코드 스캐닝 화면용, `--format junit`은 테스트 결과 화면용 보고서를 만들고, `--push`는 결과를 서버로 보냅니다
([docs/fleet.ko.md](fleet.ko.md)). 점검은 이미지에 아무것도 쓰지 않고 파일을 읽기만 합니다.

## 마운트한 루트 점검이 볼 수 없는 것

이미지는 실행 중이 아니므로, 실행 중인 시스템에만 있는 정보는 볼 수 없습니다.

- **커널 매개변수**는 sysctl.d의 파일에서 읽습니다. 파일에 설정되지 않은 값은 알 수 없으므로 그 점검은 ERROR가 됩니다(위 예의
  ES-22). 모든 커널에서 기본값이 같은 매개변수만 예외이며, `net.ipv4`의 일부가 그렇습니다. 소스 라우팅과 브로드캐스트 응답은 기본으로 꺼져
  있으므로 PASS, ICMP 리다이렉트는 켜져 있고 `log_martians`는 꺼져 있으므로 FAIL이 됩니다. `all`은 0으로 두고
  네트워크 인터페이스에만 값을 주는 설정(`net.ipv4.conf.default.rp_filter = 1`)도 ERROR가 됩니다. 호스트에 어떤 인터페이스가 있고 실제로 어떤 값을
  갖는지는 파일에 없기 때문입니다. 숨김 파일(`.99-hardening.conf`처럼
  이름이 점으로 시작하는 파일)이 바꾸는 매개변수도 ERROR가 됩니다. systemd-sysctl은 숨김 파일을 건너뛰고 procps의 `sysctl --system`은
  적용하는데, 부팅할 때 둘 중 어느 쪽이 설정을 적용하는지는 파일만으로 알 수 없기 때문입니다. 와일드카드
  줄(`net.ipv4.conf.*.log_martians = 1`)로만 설정한 매개변수도 ERROR가 됩니다. 두 도구 모두 이전 버전에서는 와일드카드를 무시하기
  때문입니다. 매개변수 이름을 그대로 적어(`net.ipv4.conf.all.log_martians = 1`) 설정하면 판단할 수 있습니다. `/etc/sysctl.conf`에 적은
  값도 판단하지 못할 수 있습니다. `sysctl --system`은 이 파일을 항상 마지막에 읽습니다. 반면 부팅할 때 설정을 적용하는 systemd-sysctl은
  `/etc/sysctl.d/99-sysctl.conf` 같은 링크가 이 파일을 가리킬 때만, 그 링크 이름의 순서에 읽으므로 뒤에 오는 파일이 값을 바꿀 수 있습니다(Debian 13과
  Ubuntu 26.04에는 이 링크가 없습니다). 두 도구의 결과가 다른 매개변수는 ERROR가 되므로, `/etc/sysctl.d`의 파일에 설정하세요. (Enterprise Linux
  7에서는 두 도구 모두 이 파일을 마지막에 읽습니다.)
  부팅할 때 ufw가 시작되면 `/etc/ufw/sysctl.conf`도 적용됩니다. Ubuntu 24.04에서는 이 파일이 `log_martians`를 끕니다. systemd는 ufw와
  systemd-sysctl의 순서를 정해 두지 않으므로, 둘이 서로 다른 값으로 정하는 매개변수는 ERROR가 됩니다. 두 파일에 같은 값을 적으세요.
  ICMP 리다이렉트는 인터페이스별 줄도 함께 봅니다. 인터페이스 하나에 리다이렉트를 켜는 줄(`net.ipv4.conf.eth0.send_redirects = 1`)이 있으면
  `sysctl.icmp-redirects`가 FAIL이 되고, 와일드카드로 켜는 줄이 있으면 ERROR가 됩니다.
- **SSH 서버**는 `sshd -T`가 아니라 설정 파일과, 유닛이나 init 스크립트가 서버에 넘기는 옵션에서 읽습니다. 여기에 없는 항목은 배포판이
  제공하는 OpenSSH 서버의 기본값으로 판단합니다. vmsctl은 Ubuntu 22.04·24.04·26.04, Debian 12·13, RHEL·Rocky Linux·AlmaLinux 9·10,
  RHEL·CentOS 7, Amazon Linux 2023, Alpine Linux 3.22의 기본값을 알고 있으며, 알고리즘 목록(`Ciphers`, `MACs`, `KexAlgorithms`)을 뺀
  모든 판정 대상 항목이 여기에 해당합니다. 정하지 않은 알고리즘 목록은 ERROR가 됩니다(`essentials`의 ES-28). 그 밖의 배포판이나 버전이거나, 배포판이 제공하지 않은 서버(`/usr/local/sbin/sshd`)이거나, sshd_config가
  포함하는 파일을 읽을 수 없으면 정하지 않은 항목이 모두 ERROR가 됩니다. 모든 접속에 적용되는 `Match` 블록(`Match all`, `Match User *`, `Match Address 0.0.0.0/0`)에서 앞의 줄과 다른 값으로 정한 항목도 마찬가지입니다. 컨테이너 이미지에서는 `ENTRYPOINT`나 `CMD`가 sshd에
  `-o` 같은 옵션이나 `-f`로 다른 설정 파일을 직접 넘기거나, 그 밖의 용도로 `sshd_config`나 `/etc/ssh`를 언급하면(`echo ... >> /etc/ssh/sshd_config`) 이 점검들이 PASS가 되지 않습니다. 시작 스크립트, supervisord, runit이 sshd에 넘기는 옵션은 확인하지 않습니다.
- **실행 중인 서비스, 열려 있는 소켓, 실제 적용된 방화벽 규칙**은 보이지 않습니다. 서비스 점검은 부팅 때 시작하도록 설정된 것(유닛
  파일, inetd)을, 방화벽 점검은 시작하도록 켜진 것을 봅니다.

어느 경우에도 추측으로 PASS 처리하지 않습니다. 판단할 수 없는 것은 ERROR나 MANUAL입니다. 파이프라인에서 어차피 이미지를 부팅한다면
(테스트용 VM) 그 안에서 점검하면(`sudo vmsctl scan`) 모두 볼 수 있습니다. Packer라면 마지막 셸 프로비저너에서 이미지를 캡처하기 전에
그렇게 점검하면 됩니다.

## 결과로 배포 막기

- `--fail-on high|medium|low`는 단계를 실패시키는 가장 낮은 심각도입니다(기본값 `low`). `--fail-on none`이면 실패시키지
  않습니다. 종료 코드 2는 점검 자체를 실행하지 못했다는 뜻입니다.
- 이 이미지들에서 받아들이기로 한 결과는 사유와 만료일을 적어 `vmsctl.yaml`에 예외로 등록하세요
  ([docs/configuration.ko.md](configuration.ko.md#예외waiver)). 그 점검 항목은 `WAIVED`가 되어 단계를 실패시키지 않습니다. vmsctl은
  `vmsctl.yaml`을 마운트한 이미지가 아니라 점검을 실행하는 머신에서 읽습니다.
- `vmsctl diff old.json new.json`으로 두 이미지의 결과를 비교하면 빌드 사이에 무엇이 나빠지고 좋아졌는지 볼 수 있습니다.
