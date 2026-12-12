# 運用ガイド

## アップタイムと障害対応

MineralRoot の `/v1/health` と PexteServer の `/v1/health` を監視する。PexteServer Manager で同期日時、複製数、通信量、保存サイズを確認する。配信サーバー稼働時に管理情報を公開する必要はなく、管理リスナーはループバックまたは運用専用の経路を使う。

MineralRoot 停止中は有効期限内の署名付き記録に基づいて既存サイトを表示できる。正規公開・更新・失効の反映には Root の復旧が必要。PexteServer は同期済みの別サーバーを用意し、障害時は同じセキュリティレベルで許可された配信元を使う。

## バックアップと復元

停止した PexteServer のデータディレクトリを検証済みの別ディレクトリへ保存・復元できる。復元先は空の新規パスを指定する。

```text
node apps/pexte-server/backup.mjs snapshot <stopped-data-dir> <new-backup-dir>
node apps/pexte-server/backup.mjs restore <backup-dir> <new-data-dir>
```

MineralRoot の SQLite は停止してから、DB と同じディレクトリに残る SQLite の付随ファイルをまとめて保全する。鍵と DB は運営のアクセス制御下で保管し、復元試験では隔離環境にコピーする。PexteServer の TLS 設定と秘密鍵はコンテンツバックアップの外で管理する。

## 鍵とログ

ネットワーク識別子ごとに開発用鍵、本番用鍵、PexteServer 鍵、公開者鍵を分離する。最上位鍵や管理トークンを Git、Web の `network.json`、テストログへ出力しない。Linux では権限を所有者に制限し、Windows ではファイルに所有者の ACL を設定する。PextePublish の `key backup` は暗号化した公開者鍵を複製する。

プロジェクトで履歴の中央集約は行わない。ブラウザの移動履歴はセッション内で使用し、ブックマークと署名済み版の比較情報はクライアントに保持する。HTTP プロキシやクラウドが別途出力するログは、チームが稼働前に保存期間と閲覧者を決める。
