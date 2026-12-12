# PextePublish

Node.js 24 を用意し、`PEXTE_KEY_PASSPHRASE` に12文字以上のパスフレーズを設定する。公開に使う鍵は認証付き暗号で保護されて `.pexte/key.enc.json` に保存される。Linux では作成時に所有者専用の権限を設定する。`public/` 内に公開するファイルを入れる。

```text
node tools/pexte-publish/cli.mjs init ./my-site my-site.mineral <network-id>
node tools/pexte-publish/cli.mjs validate ./my-site
node tools/pexte-publish/cli.mjs build ./my-site
node tools/pexte-publish/cli.mjs preview ./my-site
```

`preview` は表示したループバック URL で起動する。`build` は検証したマニフェストを `.pexte/manifest.json` に出力する。公開コマンドはその時点のファイルと現在の公開バージョンを確認して、公開用マニフェストに署名する。

承認済みの PexteServer オリジンと、ネットワーク運用者から受け取った MineralRoot 公開鍵を指定する。書き込み操作では環境変数 `PEXTE_PUBLISH_TOKEN` にサーバー運用者から受け取ったトークンを設定する。

```text
node tools/pexte-publish/cli.mjs publish ./my-site --origin <origin> --root-key <public-key>
node tools/pexte-publish/cli.mjs status ./my-site --origin <origin> --root-key <public-key>
node tools/pexte-publish/cli.mjs update ./my-site --origin <origin> --root-key <public-key>
node tools/pexte-publish/cli.mjs unpublish ./my-site --origin <origin> --root-key <public-key>
node tools/pexte-publish/cli.mjs key backup ./my-site ./my-site-key.enc.json
```

中断後は同じコマンドを同じファイルセットで再実行すると、保存済みの署名を使って再試行する。`unpublish` は正規レコードを取り下げる。第三者が既に持つ複製は残り得る。暗号化した鍵ファイルとパスフレーズを別に保管する。
