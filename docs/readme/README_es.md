# unhack

**Verifica todo lo que publicas. Demuestra cada corrección.**

Motor de verificación de seguridad sin dependencias y servidor MCP para agentes de código. Audita código, dependencias, workflows de CI y APIs HTTP locales con recibos SHA-256 (`VERIFIED_FIXED`).

[English](../../README.md)

```sh
brew install Uhudsavasindankacanokcu2/tap/unhack
unhack demo
unhack audit --save .unhack-baseline.json .
unhack verify --baseline .unhack-baseline.json .
```
