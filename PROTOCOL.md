# MineralProtocol v1

署名とハッシュの対象は RFC 8785 の JCS で正規化した UTF-8。ハッシュは SHA-256 の小文字16進数、公開鍵は Ed25519 の32バイト生鍵、署名は64バイトとし、後二者はパディングなしの Base64URL を使う。日時は UTC の ISO 8601。 [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)

| 用途 | 署名対象 |
| --- | --- |
| サイト所有者 | `{purpose: "site-manifest", manifest}` |
| サイト登録元 | `{purpose: "site-submission", manifest, ownerSignature, serverId}` |
| 正規記録 | `{purpose: "site-record", record}`。`record` は `signature` を含めない |
| ノード登録 | `{purpose: "node-registration", registration}` |
| ノード割り当て | `{purpose: "node-lease", lease}`。`lease` は `signature` を含めない |
| 公開停止 | `{purpose: "site-unpublish", request}` |

マニフェストには `protocolVersion`、`networkId`、`siteId`、`address`、`ownerId`、`ownerPublicKey`、`version`、`previousRootHash`、`entryPoint`、`files`、`redistribution`、`license`、`createdAt` を含める。ファイルは `path`、`size`、`mimeType`、`hash` を持つ。Node ID と Owner ID は対応する生公開鍵の SHA-256、Site ID は `JCS({networkId,address,purpose:"site-id"})` の SHA-256、Root Hash はマニフェスト全体の SHA-256。

正規記録はマニフェスト、所有者署名、Root Hash、発行・有効期限、MineralRoot 署名を含む。受信側は信頼済みのルート公開鍵、ネットワーク、署名の用途、有効期間、所有者、Root Hash を照合し、各ファイルを別途サイズと SHA-256 で検証する。既に観測した版より低い版、および同じ版でハッシュが異なる記録を拒否する。
