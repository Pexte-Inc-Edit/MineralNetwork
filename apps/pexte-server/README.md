# PexteServer

PexteServer は Node.js 24 上で動作する。SQLite が正規サイトの最新状態と有効な認証情報を保持し、ファイルを SHA-256 で重複排除して保存する。正規登録は全ファイルの書き込みと検証が完了してから MineralRoot に申請する。ステージングされたファイルの公開は、MineralRoot の署名済みレコードが取得できてから始まる。

## 起動

```text
node apps/pexte-server/server.mjs keygen ./pexte-node-key.json
node apps/pexte-server/server.mjs enroll ./pexte-config.json
node apps/pexte-server/server.mjs ./pexte-config.json
```

`enroll` による申請だけでは第2階層に参加できない。登録したノード ID と実際の公開オリジンを管理者に伝え、MineralRoot のプライベート管理 API で承認を受ける。

設定ファイルの `networkId`、`rootOrigin`、`rootPublicKey` に運用者から独立に受け取ったネットワーク情報を指定する。`publicOrigin` は承認されるサーバーのオリジン、`serverKeyFile` は生成した鍵ファイル、`storageDir` は専用のデータディレクトリ。公開運用では `publicOrigin` と `rootOrigin` に HTTPS を使う。直接 HTTPS を終端する場合は `tls.keyFile` と `tls.certFile` を指定する。リバースプロキシを使う場合はアプリへの接続経路を遮断された内部ネットワークに限定し、必要に応じて `behindTlsProxy` を有効にする。

| 設定 | 用途 |
| --- | --- |
| `host` / `port` | 待ち受け。既定は `127.0.0.1:8788` |
| `publisherToken` | アップロードと公開用の認証。未指定時は無効 |
| `operatorToken` | 遠隔状態の参照と手動同期。未指定時は無効 |
| `peers` | レプリケーションに使う固定オリジン一覧。署名済み Tier 2 リースを検証する |
| `corsOrigins` | ブラウザから公開 API を読むための正確なオリジン一覧 |
| `syncIntervalMs` | 同期間隔。既定は 60000、`0` で手動同期のみ |
| `limits` | `storage`、`blob`、`concurrent`、`requestsPerMinute`、`uploadPerMinute`、`downloadPerMinute` |

トークンはそれぞれ24文字以上で異なるものを設定する。設定ファイルとノード秘密鍵はサービスアカウントに限定して保管する。ストレージはハードリンクと原子的なリネームが使えるローカルファイルシステム上に作成する。1つの `storageDir` を1プロセスが専有する。強制終了後に `server.lock` が残った場合は、そのディレクトリを使うサーバーが停止していることを確認してからロックファイルのみを取り除く。

## 配信と同期

`PUT /v1/blobs/:hash` と `POST /v1/sites/publish` は公開トークンを要求する。`GET /v1/resolve/:address` は有効かつローカルに揃った公開済みレコードを返す。`GET /v1/blobs/:hash` は現在保持する公開済みレコードから参照されるデータを再検証して配信する。`GET /v1/server/lease` はキャッシュ済みの有効な承認情報を返す。

`GET /v1/operator/status` および `POST /v1/operator/sync` には運用トークンを指定する。同期は署名済みインベントリをページ単位で比較し、不足・破損のあるファイルだけを取り直す。中断された同期は次回に完了済みのファイルを再利用する。同期相手は設定と署名済みリースの両方で固定される。公開停止を確認したサーバーは対象サイトの配信を止め、同じバージョンの過去レコードへの巻き戻しを拒否する。

Root 停止中も、手元に保持したレコードの有効期限内は閲覧を継続できる。新規公開と更新には Root の応答が必要となる。ディスク上のデータ保持量は `limits.storage` で制限され、ステージング済みファイルも上限に含まれる。現時点では公開停止後もデータを保持し、自動ガベージコレクションは行っていない。複製数は同期相手で取得を検証する。

## バックアップと復元

PexteServer を停止してから、新規ディレクトリへバックアップする。復元先にも新規ディレクトリを指定する。

```text
node apps/pexte-server/backup.mjs snapshot ./pexte-data ./pexte-backup
node apps/pexte-server/backup.mjs restore ./pexte-backup ./pexte-restored
```

バックアップは SQLite の整合性と各ファイルのダイジェストを検査する。完了したバックアップには `snapshot.json` がある。復元の検証に失敗すると、起動を防ぐ `server.lock` が復元先に残る。原因を調べて別の新規ディレクトリへ復元する。ノード秘密鍵、設定とトークンは別途保護して保存する。
