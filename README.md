# MineralNetwork

MineralNetwork は、公開サイトを複数サーバーに保存し、参加ノード同士を仮想 IP で接続する開発中の独立ネットワークです。1.0 の技術合格条件と公開判定は [実装状況](IMPLEMENTATION_STATUS.md) を参照してください。

## ローカルで公開と同期を試す

Node.js 24 が必要です。追加の npm パッケージは使いません。Windows PowerShell で npm の実行ポリシーに制約がある場合は `npm.cmd` を使用できます。

```text
node scripts/local.mjs
```

[MineralBrowser](http://127.0.0.1:7604/apps/mineral-browser-web/) を開くと、ローカル公開者が PexteServer A に登録した `hello.mineral` を表示します。MineralRoot が発行した署名付き記録を確認し、PexteServer B にもファイルを同期します。ローカル API とデータは `127.0.0.1` および `.mineral/local` に置かれます。Ctrl+C で停止できます。別のポートで試す場合は環境変数 `MINERAL_LOCAL_PORT_BASE` で先頭ポート、`MINERAL_LOCAL_DIRECTORY` で別のデータディレクトリを指定してください。

[PexteServer Manager](http://127.0.0.1:7605/) は `.mineral/local/local-access.key` の `operatorToken` を入力して使用します。ローカルアクセスファイルには公開用トークンも含まれます。Git に追加せず、端末内で保管してください。

```text
npm run check
npm test
npm run build
```

`npm test` には実際のループバック通信を行う結合試験が含まれます。`npm run build` は `dist/pages` に静的版を生成します。ネットワークへ接続する成果物は `node scripts/build-web.mjs --config <public-network.json>` で署名済みの接続設定を渡してください。

- [公開コマンドと SDK](docs/PUBLISHER_GUIDE.md)
- [VPN クライアントと OS 別の設定](apps/mineral-client/README.md)
- [デスクトップで正規サイトと自由サービスを閲覧する](apps/mineral-browser/README.md)
- [PexteServer を設置する](apps/pexte-server/README.md)
- [API リファレンス](docs/API_REFERENCE.md)
- [アーキテクチャ](ARCHITECTURE.md) と [プロトコル](PROTOCOL.md)
- [WireGuard と中継の仕様](docs/VPN_SPECIFICATION.md) · [専用 DNS](docs/DNS_SPECIFICATION.md) · [WebRTC ファイル共有](packages/mineral-webrtc/README.md)
- [運用とクラウド候補](docs/CLOUD_DEPLOYMENT.md)
- [検証結果](docs/TEST_REPORT.md) · [既知の制約](docs/KNOWN_LIMITATIONS.md)

GitHub の既存 Pages デモはリポジトリ直下にあります。実 API を使うローカル版は `apps/mineral-browser-web` にあります。
