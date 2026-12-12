# テスト報告

## Windows 11 ホスト

Node.js 24.15.0 とインストール済みの Chrome、その場で作成した試験専用プロファイルを利用。Windows の OS 管理者権限を使わず、ループバックに限って実行し、**21件すべてに合格**。

| 対象 | 確認内容 |
| --- | --- |
| MineralRoot | Ed25519 と JCS、IPv4・IPv6 割り当ての重複防止、管理 API の隔離、署名・失効・競合版・所有権、SQLite 復旧 |
| PexteServer | 2台の公開と更新、複製元停止時の取得、公開停止の複製、壊れたファイルの再取得、バックアップの整合性と復元 |
| MineralBrowser | 実 API からの正規サイト表示、内部リンク、署名とハッシュ、タブ・テーマ、接続レベル変更後の表示停止 |
| P2P | 第3階層の opt-in 保管と Root 停止中の提供。Chrome の別セッション間で手動の署名済み WebRTC シグナルと 400 KiB のファイルを転送して照合 |
| MineralClient | Windows DPAPI の鍵保護、実 HTTP で参加・プロファイル発行・Root 停止後の検証。WireGuard アダプターの起動は別試験 |
| MineralRelay・DNS | TLS で認証した対象ペア間の暗号化データグラム転送と経路選択。署名済みピア宛の DNS A・AAAA・SRV とゾーン外への REFUSED |

```powershell
$env:MINERAL_CHROMIUM = '<path-to-chrome-or-edge>'
node --test --test-isolation=none
```

TLS 中継試験では OpenSSL で使い捨ての証明書を生成する。Windows では Git for Windows に含まれる OpenSSL も利用できる。 [OpenSSL の `req` コマンド](https://docs.openssl.org/3.5/man1/openssl-req/)

Go 1.26.12 の Windows テストで Node が生成した共通署名データを検証し、`go -C packages/mineral-sdk-go test -v ./...` で合格。`npm run check`、`npm run build`、`npm run pack:pexte` と TAR の一覧検査も実施。

Wrangler 4.173.1 でローカル D1 にマイグレーションし、実 workerd／Miniflare の2 Worker 間で同じ D1 を利用。署名済みのノード割り当て、承認、公開、更新、名前解決、失効、管理 API の隔離、レート上限を確認した。 [MineralRoot の再現手順](../apps/mineral-root/README.md)

## Ubuntu 24.04 WSL2

分離した2つのクライアント名前空間と、その間の1つのルーター名前空間を使用した。OS の WireGuard インターフェースで実パケットを送り、仮想 IPv4・IPv6 の TCP・UDP 双方向通信と明示的に開けていない TCP ポートの拒否を検証した。

- 直接 UDP を遮断し、手動中継と自動中継の両方で TCP・UDP を確認。中継停止と直接経路の再許可後は、接続が直接経路に復帰した。
- ネイティブ閲覧で IPv4／IPv6 経由の動的 HTML を取得し、Level 5 で第3階層への閲覧とルートを拒否。切断後はインターフェースとフィルターを削除し、デフォルトルートを保持した。
- MineralClient の認証付きローカル管理 API を呼び出し、同じ名前空間で実 WireGuard アダプターを起動・停止した。

再現用の `sudo env MINERAL_TEST_RELAY=2 bash tests/network/linux-wireguard.sh` は、使い捨ての名前空間を作成する。依存ツールは [クライアントの導入手順](../apps/mineral-client/README.md) を参照。

## 公開前

Windows の WireGuard アダプターとファイアウォール、Windows／Linux の split DNS、異なる実回線と NAT、実環境の双方向 P2P と中継、長時間および高負荷、クラウド本番の復旧は閉じた試験ネットワークで検証する。
