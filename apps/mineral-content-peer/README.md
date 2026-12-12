# MineralContentPeer

選択した正規サイトだけを保存・再配信する、任意参加の第3階層ピアです。キャッシュと配信は別のコマンドです。`serve` は転送や探索を開始せず、明示した配信用ポートだけを待ち受けます。

Node.js 24 と、MineralRoot から取得した自分の有効な Tier 3 リースを用意します。リースの API オリジンは、クライアントがアクセスするピアの HTTPS オリジンと一致させます。

MineralClient で作成した ID を使います。`enroll` の最後の引数にピアの API オリジンを指定し、返されたリースを UTF-8 の JSON ファイルとして保存します。仮想ネットワークで接続するクライアントは、ピアのノード ID と TCP ポートをそれぞれの接続・着信設定で許可します。

```text
node apps/mineral-client/client.mjs enroll <identity.json> <root-origin> <network-id> <pinned-root-key> <vpn-endpoint-or-> <content-peer-origin>
```

| 設定 | 内容 |
| --- | --- |
| `redistribute` | 参加に同意した場合に `true` |
| `siteAddresses` | 保存と再配信を選択したサイト。最大32件 |
| `networkId` / `rootPublicKey` | 独立に確認したネットワークの識別子とルート公開鍵 |
| `sourceOrigin` | 取得先として指定する承認済み PexteServer のオリジン |
| `storageDir` | 通常の閲覧キャッシュとは別の専用データディレクトリ |
| `leaseFile` / `serverKeyFile` | 署名済みの Tier 3 リースと対応する本人のノード鍵ファイル |
| `publicOrigin` | リース署名に含まれるピア自身のオリジン |
| `host` / `port` | 仮想 IP と待受ポート。ローカル検証ではループバックも利用可 |
| `tls.keyFile` / `tls.certFile` | 仮想 IP で配信する HTTPS の鍵と証明書 |
| `corsOrigins` | ブラウザから読み取る場合の許可オリジン |
| `maxStorageBytes` | 保存容量上限。既定は128 MiB |

```text
node apps/mineral-content-peer/server.mjs cache ./content-peer.json
node apps/mineral-content-peer/server.mjs serve ./content-peer.json
```

`cache` は署名済みマニフェストで再配信が許可されたファイルだけを取得し、ハッシュを照合して保存します。`serve` は署名済みのリースと公開レコードの有効期限に従います。停止中に `cache` を再実行すると、更新や公開停止を反映してから再起動できます。キャッシュの更新は、指定済みの PexteServer へ明示的に接続して実行します。

ブラウザの署名済み接続設定にこのピアのリースを加えると、Tier 3 を許可するレベルで閲覧できます。Level 1 の閲覧テストでは、Root と公開元 PexteServer を停止した状態でピアから取得しています。
