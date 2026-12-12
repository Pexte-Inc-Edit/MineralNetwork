# クラウドの構成と承認事項

| 用途 | 候補 | 配置と無料枠の確認 |
| --- | --- | --- |
| MineralRoot | Linux VM または Workers と D1 | 初期の Node/SQLite 版は Linux VM へ配置可能。Workers Free のリクエスト上限と D1 の読み取り・書き込み・保存上限を別々に監視する。 |
| PexteServer と VPN | Pexte チームの Linux VM または OCI Always Free | VM は HTTPS と WireGuard 用 UDP を用途別に受け付ける。OCI の無償 VM はホームリージョンと空き容量に依存する。 |
| MineralBrowser Web | GitHub Pages | `dist/pages` の静的ファイルを配信する。PexteServer は Pages の正確なオリジンを CORS で許可する。ブラウザ設定に秘密を含めない。 |

無料枠は 2026-12-12 に公式資料で確認した。Workers Free は1日10万リクエスト、D1 Free は1日500万行読み取り・10万行書き込みと合計5 GBの保存枠が示されている。クラウドを確保する時点で、地域・運用形態・アカウントの利用条件を確認する。 [Workers の制限](https://developers.cloudflare.com/workers/platform/limits/) · [D1 の料金](https://developers.cloudflare.com/d1/platform/pricing/) · [OCI Always Free](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) · [GitHub Pages の制限](https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits)

## 非公開環境での立ち上げ

1. 承認済みのホストで Node.js 24 を準備し、MineralRoot の署名鍵を `node apps/mineral-root/server.mjs keygen <private-key-file>` で作成する。環境変数 `MINERAL_NETWORK_ID`、`MINERAL_ROOT_KEY_FILE`、`MINERAL_ROOT_DB`、`MINERAL_ADMIN_TOKEN` を指定し、`node apps/mineral-root/server.mjs` を起動する。公開リスナーの手前で TLS を終端し、管理用ループバックポートを転送対象から除く。
2. `node apps/pexte-server/server.mjs keygen <keyfile>` で PexteServer 鍵を生成する。JSON 設定の `rootOrigin`、`rootPublicKey`、`serverKeyFile`、`networkId`、`publicOrigin`、`storageDir` に配備先の値を設定する。`rootOrigin` と `publicOrigin` は HTTPS の正確なオリジンを用いる。`publisherToken` と `operatorToken` は別々の値にする。
3. `node apps/pexte-server/server.mjs enroll <config.json>` で申請し、管理リスナーの `POST /v1/admin/nodes/approve` に `{"nodeId":"…"}` を渡す。TLS 証明書を設定するか、ループバックまたは内部プロキシで TLS を終端する。`node apps/pexte-server/server.mjs <config.json>` で起動する。
4. 配布する Web 版を `node scripts/build-web.mjs --config <public-network.json>` で生成する。設定には `networkId`、`rootPublicKey`、有効な署名済みノードリースの `sources`、任意の `defaultSite` を入れる。配信元のリースは有効期限前に更新する。

Docker Compose はホストのループバックから PexteServer へ接続する構成を用意している。コンテナ内の `pexte.json` で `host` を `0.0.0.0`、`port` を `8788`、`storageDir` を `/var/lib/mineral` にし、公開 TLS の終端を用意する場合は `behindTlsProxy` を `true` にする。`MINERAL_CONFIG_DIR` に `pexte.json` と設定で参照する秘密鍵、`MINERAL_DATA_DIR` にコンテナの `node` ユーザーが書き込める専用データディレクトリを指定し、`docker compose -f infrastructure/docker/compose.yaml up --build` を実行する。

公開前にバックアップ復元、鍵の交換、利用量監視、Pexte チームの権限分担を確認する。契約、課金設定、公開アカウントの変更、GitHub Pages デプロイは承認後に行う。
