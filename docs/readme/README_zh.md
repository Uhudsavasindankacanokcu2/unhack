# unhack

**验证你交付的一切，用哈希凭证证明每一个修复。**

零依赖的安全验证引擎与 MCP 服务器，专为编程 Agent 打造。一次运行即可审计源码、依赖、CI 工作流和本地 HTTP API，生成 SHA-256 证据包，并在修复后验证 `VERIFIED_FIXED`。

[English](../../README.md)

## 快速开始

```sh
brew install Uhudsavasindankacanokcu2/tap/unhack
unhack demo
unhack audit --save .unhack-baseline.json .
unhack verify --baseline .unhack-baseline.json .
```

## MCP 配置

```json
{
  "mcpServers": {
    "unhack": { "command": "unhack", "args": ["mcp"] }
  }
}
```
