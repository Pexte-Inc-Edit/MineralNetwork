# サイト公開

ローカルネットワークの起動後、別のターミナルで公開対象を作成します。初回から「公開者鍵用のパスフレーズ」を利用してください。`init` は暗号化した鍵と HTML テンプレートを作成します。

```text
node tools/pexte-publish/cli.mjs init .mineral/my-site my-site.mineral mineral-local
node tools/pexte-publish/cli.mjs validate .mineral/my-site
node tools/pexte-publish/cli.mjs build .mineral/my-site
node tools/pexte-publish/cli.mjs preview .mineral/my-site
```

`PEXTE_KEY_PASSPHRASE` に作成時のパスフレーズ、`PEXTE_PUBLISH_TOKEN` に PexteServer から発行された公開用トークンを設定します。ローカル運用用トークンは `.mineral/local/local-access.key`、ルート公開鍵は `.mineral/local/root.key` の `publicKey` にあります。`root.key` のファイル全体は秘密鍵として扱います。

```text
node tools/pexte-publish/cli.mjs publish .mineral/my-site --origin http://127.0.0.1:7602 --root-key <publicKey>
node tools/pexte-publish/cli.mjs status .mineral/my-site --origin http://127.0.0.1:7602 --root-key <publicKey>
```

更新は `update`、登録解除は `unpublish` を使い、同じ接続引数を渡します。バックアップは `node tools/pexte-publish/cli.mjs key backup .mineral/my-site <destination>` で取得します。公開解除後も、既に他者が受け取ったファイルは各保存先に残り得ます。

SDK の `createManifest`、`signManifest`、`MineralClient.stage`、`MineralClient.publish` で同じ経路を利用できます。公開者トークンは自分で管理するサーバーや CLI に渡し、静的 Web 版の接続設定には含めません。
