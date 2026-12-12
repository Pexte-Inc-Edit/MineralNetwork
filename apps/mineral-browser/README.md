# MineralBrowser Desktop

Node.js 24 と、インストール済みの Chrome または Edge を使います。通常のブラウザとは別のプロファイルでアプリウィンドウを開きます。

```text
node apps/mineral-browser/desktop.mjs --config <public-network.json> --browser <ChromeまたはEdgeの実行ファイル>
```

ローカル用の `network.json` は `node scripts/local.mjs` の実行中に `http://127.0.0.1:7604/apps/mineral-browser-web/network.json` から取得でき、ループバック HTTP の配信元を使う場合は `--allow-local` を指定します。

## 第3階層の自由サービス

MineralClient を起動し、対象ノードを許可する有効な VPN プロファイルを用意します。表示したいサービスを自分で選択したうえで、次の形式の JSON にします。`name` はこの端末での表示名で、`nodeId` は接続先の署名済み Node ID です。`family` は `4` または `6`、`path` の既定値は `/` です。

```json
{
  "enabled": true,
  "services": [{
    "name": "clock.free.mineral",
    "nodeId": "<64文字のNode ID>",
    "port": 30049,
    "family": 4,
    "path": "/"
  }]
}
```

```text
node apps/mineral-browser/desktop.mjs --config <public-network.json> --browser <実行ファイル> --vpn-profile <vpn.json> --services <services.json>
```

VPN が許可した第3階層の相手の仮想 IP へ、指定した相手・ポート・パスで直接接続します。サービスの運営者は [サンプルの HTTP サーバー](../../examples/dynamic-service/server.mjs) を `node examples/dynamic-service/server.mjs <仮想IP> 30049` で起動でき、対象の利用者を VPN の着信許可に追加します。Level 5 では自由サービスを拒否します。

自由サービスは、取得時にサーバーが生成した HTML の読み取り表示に対応します。実行環境の隔離方針により、認証フォーム、動的なブラウザスクリプト、外部へのリダイレクトは扱いません。
