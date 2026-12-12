# MineralNetwork アーキテクチャ

```mermaid
flowchart TD
  Publisher[公開者 / PextePublish] -->|ファイルと所有者署名| A[PexteServer A]
  A -->|署名付き登録申請| Root[MineralRoot / SQLite]
  Root -->|正規記録・ノード証明| A
  A <-->|署名・ハッシュ検証付き同期| B[PexteServer B]
  Viewer[MineralBrowser] -->|HTTPS / 正規記録とコンテンツ| A
  Viewer -->|フォールバック| B
  Client[MineralClient] <-->|WireGuard / IPv4・IPv6| Peer[第3階層の許可済みピア]
```

MineralRoot は信頼の起点となる公開鍵、ノードの割り当て、サイトのマニフェストと更新順序を扱う。PexteServer は SHA-256 をキーとするファイルを永続化し、正規記録が検証されてから閲覧と複製に使う。第3階層のサービスは参加者の端末で実行する。

ローカル実装は Node.js 24 の Web Crypto と SQLite を使用する。TypeScript と Go を含む外部実装との境界は HTTP と共通署名形式に置く。仮想アダプターと暗号化データ経路には、OS が提供または実行する WireGuard を使う。ループバック HTTP は開発環境に限る。

Web 版は HTTPS と Web Crypto で正規記録および受信バイトを検証する。閲覧コンテンツは、承認した要素に絞った静的 HTML を不透明オリジンのサンドボックスで表示する。既存の GitHub Pages デモはリポジトリ直下にあり、実 API 接続版のビルド入力は `apps/mineral-browser-web` に置く。

`.mineral` と `.pexte` は独立した設定上の内部候補とする。2026-12-12 時点で両者は IANA のルートゾーンに掲載されていない。公開 DNS の将来割り当ては変わり得るため、導入時に再確認し、内部サフィックスのみを専用リゾルバへ送る。 [IANA Root Zone Database](https://www.iana.org/domains/root/db)
