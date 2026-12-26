# unhack

**Prüfe alles, was du auslieferst. Beweise jeden Fix.**

Abhängigkeitsfreie Sicherheits-Verifizierungs-Engine und MCP-Server für Coding-Agents. Prüft Code, Abhängigkeiten, CI-Workflows und lokale HTTP-APIs mit SHA-256-Nachweisen (`VERIFIED_FIXED`).

[English](../../README.md)

```sh
brew install Uhudsavasindankacanokcu2/tap/unhack
unhack demo
unhack audit --save .unhack-baseline.json .
unhack verify --baseline .unhack-baseline.json .
```
