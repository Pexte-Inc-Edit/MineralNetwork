# MineralSDK Go

Go 1.23 以上で使用できる、標準ライブラリのみの v1 読み取りクライアント。MineralRoot の公開鍵を事前に設定し、Root と公開者の Ed25519 署名、マニフェストの SHA-256、アセットのサイズと SHA-256 を検証する。

```go
import mineral "github.com/Pexte-Inc-Edit/MineralNetwork/packages/mineral-sdk-go"

client, err := mineral.NewClient(mineral.Config{
    Origin:        pexteOrigin,
    NetworkID:     networkID,
    RootPublicKey: trustedRootPublicKey,
})
if err != nil {
    return err
}
if _, err := client.ServerLease(ctx); err != nil {
    return err
}
site, err := client.Resolve(ctx, "hello.mineral")
if err != nil {
    return err
}
for _, asset := range site.Manifest.Files {
    if asset.Path == site.Manifest.EntryPoint {
        page, err := client.Blob(ctx, asset)
        if err != nil {
            return err
        }
        // Use page as verified bytes.
        _ = page
    }
}
```

MineralRoot に対しては `Node` でノードの割り当てを読める。オフラインで検証する場合は `VerifySiteRecord`、`VerifyNodeLease` を使う。ローカル開発でループバックの HTTP を使う場合は `AllowLoopbackHTTP` を有効にする。HTTPS が既定で、HTTP リダイレクトは拒否する。

サイトの巻き戻しチェックは `Client` の生存期間に適用する。サイトの公開、CLI 操作、VPN 管理は Go SDK の現状の対象外。サイト公開には [PextePublish](../../tools/pexte-publish/cli.mjs) を使用できる。

同梱テストは JavaScript の共通プロトコルで署名したベクトルを Go で検証する。ベクトルの生成に用いる鍵は公開済みのテスト専用定数。

```sh
go -C packages/mineral-sdk-go test ./...
```
