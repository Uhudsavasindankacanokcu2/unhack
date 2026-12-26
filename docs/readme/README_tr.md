# unhack

**Yayınladığın her şeyi doğrula, her düzeltmeyi kanıt makbuzuyla ispatla.**

Kodlama ajanları için sıfır bağımlılıklı güvenlik doğrulama motoru ve MCP sunucusu. Kaynak kodunu, bağımlılıkları, CI iş akışlarını ve yerel HTTP API'lerini denetler; yama sonrası `VERIFIED_FIXED` sonucunu SHA-256 kanıt makbuzuyla doğrular.

[English](../../README.md)

## Hızlı başlangıç

```sh
brew install Uhudsavasindankacanokcu2/tap/unhack
unhack demo
unhack audit --save .unhack-baseline.json .
unhack verify --baseline .unhack-baseline.json .
```
