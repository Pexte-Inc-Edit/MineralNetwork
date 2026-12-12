# API リファレンス

公開 HTTP API はプロトコル v1 を使用します。HTTPS オリジンを使用し、開発環境では `127.0.0.1` の HTTP を許容します。正規記録とノード証明の署名形式は [PROTOCOL.md](../PROTOCOL.md) を参照してください。

MineralRoot の機械可読な定義は [OpenAPI 3.1](../apps/mineral-root/openapi.json) を参照してください。

## MineralRoot

| メソッドとパス | 内容 |
| --- | --- |
| `GET /v1/health` | 稼働状態 |
| `GET /v1/network/metadata` | 署名済みネットワーク ID とアドレス範囲 |
| `GET /v1/network/keys` | ルート公開鍵情報 |
| `POST /v1/nodes/register` | `{registration,signature}` からノード割り当てを作成・更新 |
| `GET /v1/nodes/:id` | 署名済みノードリース |
| `GET /v1/nodes`、`GET /v1/nodes/trusted` | ページ分割されたノードまたは認証済みノード |
| `POST /v1/sites/register`、`POST /v1/sites/update` | 認証済み PexteServer が署名を添えて正規版を登録 |
| `GET /v1/sites/:id` | Root が署名した正規記録または公開停止記録 |
| `GET /v1/sites?after=…&limit=…` | `{records,next}` のページ |
| `GET /v1/resolve/:address` | 正規名から有効な記録を取得 |

管理リスナーの `POST /v1/admin/nodes/approve` と `/v1/admin/nodes/revoke` には `Authorization: Bearer <admin-token>` と JSON の `{"nodeId":"…"}` を渡します。

## PexteServer

| メソッドとパス | 内容 |
| --- | --- |
| `GET /v1/health` | 稼働状態 |
| `GET /v1/server/lease` | 当該配信元の有効な署名済みリース |
| `GET /v1/resolve/:address`、`GET /v1/sites/:id` | 配信可能な記録。ID 指定は署名済み公開停止記録も返す |
| `GET /v1/sites?after=…&limit=…` | `{records,next}` の配信インベントリ |
| `PUT /v1/blobs/:hash` | 生のファイルを登録前に保存。公開者トークン必須 |
| `POST /v1/sites/publish` | `{manifest,ownerSignature}` で初回公開または更新。公開者トークン必須 |
| `POST /v1/sites/unpublish` | `{request,ownerSignature}` で公開停止。公開者トークン必須 |
| `GET /v1/blobs/:hash` | 正規掲載中の内容を生バイトで取得 |
| `GET /v1/operator/status`、`POST /v1/operator/sync` | 管理状態と手動同期。運営トークン必須 |

SDK で公開記録を読む場合は、配信元のリース、対象ネットワーク、サイトの署名と各ファイルのサイズおよび SHA-256 を検証してください。
