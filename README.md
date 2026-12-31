# Patchwise vulnerability feed

Patchwise(Windows 설치 프로그램 취약점 점검 앱)가 매일 내려받는 공개 피드입니다.

- 주소: `https://raw.githubusercontent.com/blue-code/patchwise-feed/main/v1/feed.json`
- 갱신: GitHub Actions가 매일 06:17(KST) 무렵 생성합니다. 실패하거나 시간이 초과되면 `feed-failure` 이슈가 열립니다.
- 모자란 피드는 게시하지 않습니다. 버전 정보를 얻지 못한 CVE가 하나라도 있거나, 직전 피드보다 취약점이 크게 줄었거나, 0건이면 멈추고 마지막 피드를 그대로 둡니다. 앱은 7일이 지나면 "확인 필요"로 바꿔 보여 줍니다.
- 내용: [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 목록 가운데 `products.json`에 정한 Windows 프로그램에 해당하는 항목과, [NVD](https://nvd.nist.gov/)에 공개된 영향 버전 범위.
- 사용자 데이터는 들어가지 않습니다. 앱은 이 파일을 내려받기만 하고 PC 정보를 보내지 않습니다.

This repository publishes a daily JSON feed of actively exploited vulnerabilities (CISA KEV, CC0) for common Windows desktop programs, with affected version ranges from the NVD API. This product uses data from the NVD API but is not endorsed or certified by the NVD.

| 파일 | 설명 |
|---|---|
| `v1/feed.json` | 앱이 읽는 피드 (schemaVersion 1) |
| `v1/stats.json` | 마지막 생성 통계 |
| `cache/nvd-cache.json` | NVD 조회 캐시(14일). 실패한 날에도 받은 만큼 저장 |
| `products.json` | 점검 대상 프로그램 목록과 매칭 규칙 |
| `build_feed.py` | 생성 스크립트(파이썬 표준 라이브러리) |

## 게시를 멈추는 기준

| 기준 | 이유 |
|---|---|
| NVD에서도 캐시에서도 버전 정보를 얻지 못한 CVE가 있음 | 빠진 채로 게시하면 앱이 위험한 PC에도 0개라고 말함 |
| NVD가 빈 응답을 줌 | 실패로 세고 캐시하지 않음. 캐시로 메울 수 있으면 메움 |
| 취약점 합계가 직전 피드보다 10% 넘게 줄어듦 | 평소에는 하루에 몇 건만 바뀜. 두 피드에 모두 있는 프로그램만 비교함 |
| 5건 이상이던 프로그램이 절반 넘게 줄어듦 | 작은 프로그램 하나가 통째로 비어도 합계로는 드러나지 않음 |
| 취약점이 0건 | 어떤 경우에도 게시하지 않음 |

프로그램을 `products.json`에서 빼는 것은 줄어든 것으로 세지 않으므로 그대로 됩니다.
규칙을 좁히는 등 일부러 줄였다면 Actions > Vulnerability feed > Run workflow에서 `allow_drop`을 켜고 한 번 실행합니다.
그 결과가 다음 비교의 기준이 되므로 자동 실행에는 켜지 않습니다. 로컬에서는 `--allow-drop`입니다.

새 CVE가 KEV에 먼저 오르고 NVD에 아직 없으면 NVD에 올라올 때까지 게시가 멈춥니다. 이슈의 실행 기록에 CVE 번호가 나옵니다.
