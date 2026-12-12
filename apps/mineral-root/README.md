# MineralRoot

MineralNetwork の登録機関。ノードの公開鍵、仮想 IP 割り当て、信頼状態と、署名済みサイトマニフェストを SQLite に保存する。サイトファイルの保存と配信は PexteServer が担当する。

## ローカル実行

Node.js 24 以上を使う。リポジトリのルートで以下を PowerShell から実行すると、開発鍵と DB はリポジトリ外の一時ディレクトリに作成される。

```powershell
$rootDirectory = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "mineral-root-$([guid]::NewGuid())")
$env:MINERAL_NETWORK_ID = 'team-testnet'
$env:MINERAL_ROOT_KEY_FILE = Join-Path $rootDirectory.FullName 'root-key.json'
$env:MINERAL_ROOT_DB = Join-Path $rootDirectory.FullName 'root.sqlite'
$env:MINERAL_ADMIN_TOKEN = node -p "require('node:crypto').randomBytes(32).toString('base64url')"
$env:MINERAL_ALLOW_LOCAL_HTTP = '1'
node apps/mineral-root/server.mjs keygen $env:MINERAL_ROOT_KEY_FILE
node apps/mineral-root/server.mjs
```

公開 API は既定で `127.0.0.1:7600`、管理 API は `127.0.0.1:7601` で待ち受ける。リモートの公開 API 接続は TLS を終端するリバースプロキシを使用する。管理リスナーはループバックに保持する。PexteServer の API オリジンは HTTPS を使用し、`MINERAL_ALLOW_LOCAL_HTTP=1` でループバック HTTP を許可できる。Web から利用する場合は `MINERAL_CORS_ORIGIN` に閲覧元オリジンを指定する。

Root 公開鍵と鍵 ID は `keygen` の表示値から信頼済みの経路を通して配布する。秘密鍵、管理トークン、DB のアクセスをサービス用アカウントに限定する。Windows では秘密鍵ディレクトリの ACL を使用する。仮想 IP 範囲は `MINERAL_IPV4_CIDR` と `MINERAL_IPV6_CIDR` で指定する。既定値は `100.109.0.0/24` と `fd42:f1bf:3c10:1::/64` で、接続先の既存経路との重複を確認して変更する。DB は Network ID、Root 公開鍵、プールに紐付く。

## 管理と復旧

PexteServer の管理者と、ノード ID および登録したオリジンを照合する。管理リスナーの `POST /v1/admin/nodes/approve` に `{"nodeId":"…"}` と管理用 Bearer トークンを送信する。認証を取り消す場合は同じ入力を `POST /v1/admin/nodes/revoke` に送る。失効したノードは新しい鍵で登録し直す必要がある。

SQLite のバックアップはプロセスを停止し、DB と、残っている場合は対応する WAL および SHM ファイルを同時点の組として保全する。復旧時は同じ Network ID、プール、Root 鍵を設定し、保全した DB を別のディレクトリで開いて `/v1/health`、既存名解決、既存ノード照会を確認する。暗号化した鍵のバックアップは別のアクセス制御された場所に保管する。

サイトレコードは最長7日間、ノード割り当ては1時間有効。有効な情報をクライアントが保持していれば Root 停止中も検証できる。発行済み署名の即時失効とオフライン最高鍵を使う鍵更新は未実装。

## Cloudflare Workers と D1

Worker の入口は [worker.mjs](worker.mjs)、構成は [wrangler.example.toml](wrangler.example.toml) にある。同じ Fetch ハンドラと SQL スキーマを Node と Worker が使用する。クラウド上での検証は未実施。

承認済み環境ではひな形の DB 名と UUID を運用値に置き換え、[schema.sql](schema.sql) を D1 に適用する。公開 Worker は `MINERAL_ROOT_MODE=public` を使う。管理 Worker は別名で `MINERAL_ROOT_MODE=admin` とし、認証で保護した経路に配置する。両者に同じネットワーク、プール、D1 バインディングと日常署名用の鍵を設定する。鍵 JSON は `MINERAL_ROOT_IDENTITY` に、管理 Worker 専用のトークンは `MINERAL_ADMIN_TOKEN` にシークレットとして登録する。

公式の [D1 CLI](https://developers.cloudflare.com/d1/cli-commands/)、[Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/) と [レート制限バインディング](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/) を参照。

### Worker と D1 のローカル結合試験

Miniflare 5 のローカル `workerd` で公開用と管理用の Worker を起動し、同じ一時 D1 データベースに接続する。外部の Cloudflare アカウントやサービスへの認証は不要。

```powershell
$mineralRuntimeDir = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "mineral-miniflare-$([guid]::NewGuid())")
npm.cmd install --prefix $mineralRuntimeDir.FullName --ignore-scripts --no-audit --legacy-peer-deps miniflare@5.20261208.1
$env:MINERAL_MINIFLARE_DIRECTORY = $mineralRuntimeDir.FullName
node --test --test-isolation=none apps/mineral-root/worker.integration.mjs
```

Windows で Miniflare 5.20261208.1 と workerd 1.20261208.1 を使用し、管理 API の隔離、署名付き IPv4・IPv6 リース、サイト登録・更新・解決、ノード失効、レート制限を確認した。Wrangler 4.173.1 の `d1 execute --local` でも設定例からスキーマを適用し、3テーブルが作成されたことを確認した。

Linux でも、Miniflare を一時ディレクトリにインストールして `MINERAL_MINIFLARE_DIRECTORY` に指定し、同じ Node コマンドを実行できる。ランタイムと実リソースとの違いは [Miniflare の公式資料](https://developers.cloudflare.com/workers/testing/miniflare/) を参照。

## API とテスト

リクエストとレスポンスの型は [OpenAPI](openapi.json)、署名対象と検証規則は [PROTOCOL.md](../../PROTOCOL.md) を参照。一覧は `next` が `null` になるまで `after` に入れて取得する。サイト一覧はページ当たり最大12件。

```sh
node --test apps/mineral-root/service.test.mjs
```
