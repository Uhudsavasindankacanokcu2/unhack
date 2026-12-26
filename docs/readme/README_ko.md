# unhack

**배포하는 모든 코드를 검증하고, 모든 수정을 해시 영수증으로 증명하세요.**

코딩 에이전트를 위한 제로 의존성 보안 검증 엔진 및 MCP 서버입니다. 소스 코드, 의존성, CI 워크플로, 로컬 HTTP API를 점검하고 패치 후 `VERIFIED_FIXED`를 증명합니다.

[English](../../README.md)

## 빠른 시작

```sh
brew install Uhudsavasindankacanokcu2/tap/unhack
unhack demo
unhack audit --save .unhack-baseline.json .
unhack verify --baseline .unhack-baseline.json .
```
