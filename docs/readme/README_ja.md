# unhack

**出荷するすべてを検証し、すべての修正を証拠レシートで証明する。**

コーディングエージェント向けのゼロ依存セキュリティ検証エンジン兼 MCP サーバー。ソースコード・依存関係・CI ワークフロー・ローカル HTTP API を検査し、修正後に `VERIFIED_FIXED` を決定論的に検証します。

[English](../../README.md)

## クイックスタート

```sh
brew install Uhudsavasindankacanokcu2/tap/unhack
unhack demo
unhack audit --save .unhack-baseline.json .
unhack verify --baseline .unhack-baseline.json .
```
