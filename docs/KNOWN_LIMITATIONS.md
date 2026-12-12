# 既知の制約

- 対象 OS は Windows 11 と Linux。実 WireGuard の確認環境は Ubuntu 24.04 WSL2 の分離ネットワーク。Windows は管理者権限を持つ試験機と公式 WireGuard が必要。
- ブラウザの静的正規サイトはサンドボックス内で表示する。実行するアプリケーションの JavaScript、フォーム、外部リソースや動的ログインは表示対象外。
- WebRTC は手動での接続コード交換を前提に、1回の転送で最大 4 MiB の1ファイルを取得する。自動探索、STUN／TURN、ブラウザの永続 P2P ストレージは保留。 [WebRTC の利用手順](../packages/mineral-webrtc/README.md)
- 配布用 Web 設定に埋め込んだリースは期限切れになる。独立した発行先での更新方法を公開構成に入れる必要がある。ローカル起動スクリプトは Root と接続できる間に署名済みの配信元を更新する。
- 無料クラウドの確保、本番のエンドポイント、配布ライセンス、Windows／Linux インストーラー、実回線試験は未完了。 [進捗表](../IMPLEMENTATION_STATUS.md)
