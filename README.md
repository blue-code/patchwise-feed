# Patchwise vulnerability feed

Patchwise(Windows 설치 프로그램 취약점 점검 앱)가 매일 내려받는 공개 피드입니다.

- 주소: `https://raw.githubusercontent.com/blue-code/patchwise-feed/main/v1/feed.json`
- 갱신: GitHub Actions가 매일 06:17(KST) 무렵 생성합니다. 실패하면 `feed-failure` 이슈가 열립니다.
- 내용: [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 목록 가운데 `products.json`에 정한 Windows 프로그램에 해당하는 항목과, [NVD](https://nvd.nist.gov/)에 공개된 영향 버전 범위.
- 사용자 데이터는 들어가지 않습니다. 앱은 이 파일을 내려받기만 하고 PC 정보를 보내지 않습니다.

This repository publishes a daily JSON feed of actively exploited vulnerabilities (CISA KEV, CC0) for common Windows desktop programs, with affected version ranges from the NVD API. This product uses data from the NVD API but is not endorsed or certified by the NVD.

| 파일 | 설명 |
|---|---|
| `v1/feed.json` | 앱이 읽는 피드 (schemaVersion 1) |
| `v1/stats.json` | 마지막 생성 통계 |
| `cache/nvd-cache.json` | NVD 조회 캐시(14일) |
| `products.json` | 점검 대상 프로그램 목록과 매칭 규칙 |
| `build_feed.py` | 생성 스크립트(파이썬 표준 라이브러리) |
