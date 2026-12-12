# 実装状況

2026-12-13 時点の開発版は **0.1.0**。ローカルでの正規公開・分散保存、Linux の WireGuard 直接通信と中継、ブラウザ間の WebRTC を検証済み。1.0 の判定には Windows 実機と独立した回線での閉じた受け入れ試験が残る。

| 対象 | 実装と検証 |
| --- | --- |
| Phase 0–1 共通基盤 | Node.js 24、SQLite、Ed25519、SHA-256、RFC 8785 のプロトコル。Windows の JS と Go の署名相互運用試験に合格。 |
| Phase 2 MineralVPN | WireGuard のホスト経路、レベル別ピア制御、明示的な着信許可、認証付き内部リレー。Windows は DPAPI と登録の機能試験を実施。Linux は WSL2 の分離名前空間で直接の IPv4・IPv6、TCP・UDP を確認。 |
| Phase 3–4 MineralRoot・PexteServer | 署名済みアドレス割り当て、サーバー認証・失効、バージョン管理、正規コンテンツの2台同期、公開停止、破損修復、バックアップ・復元。Windows のループバックで確認。Workers/D1 アダプターはローカル workerd と D1 で検証済み。 |
| Phase 5 MineralDNS | 内部 A・AAAA・SRV、署名済みサイトからの割り当て、TCP/UDP 応答と公開 DNS への転送禁止。OS の split DNS は実装済みで OS 別の実地検証が残る。 |
| Phase 6 MineralClient | CLI で鍵生成・参加・プロファイル作成、認証付きローカル管理画面で接続・切断・仮想 IP と通信量の確認。Windows 11 用の実機アダプター試験が残る。 |
| Phase 7 MineralBrowser | Web の正規閲覧と Chromium アプリウィンドウを用意。デスクトップの自由サービスはサーバー生成 HTML の読み取り表示に対応。 |
| Phase 8 P2P | 任意参加の第3階層キャッシュ。WebRTC の手動署名シグナルと選択したファイルの取得を同一ホストの Chrome 2セッションで確認。 |
| Phase 9 OSS 候補 | PextePublish CLI、TypeScript／Go の SDK、状態確認と同期の Manager、ソース候補アーカイブ、Docker 設定。Go SDK は読み取り・検証。GUI 公開ツール、署名済みインストーラー、配布ライセンスの承認が残る。 |
| Phase 10 MineralShield | レベル別接続、明示的な再配信、署名検証、ブラウザ隔離、出口ルートの拒否。全種別の個人ブロック管理や永続キャッシュ管理の GUI が残る。 |
| Phase 11–13 検証と展開 | ローカル結合試験を実施。異回線／NAT、Windows 実機 VPN、負荷試験、運用リージョンの確認、クラウド契約・課金、本番鍵、GitHub Pages と配布物の公開が残る。 |

## 完成判定に残る項目

- Windows 11 の仮想アダプター、着信制御、split DNS の実機試験。Windows 側の WireGuard ドライバー導入には管理者が使える試験端末が必要。
- 異なる2つの実回線での直接通信、NAT と中継フォールバック、ブラウザ・P2P・DNS の相互運用。分離名前空間とループバックで得た結果は [テスト報告](docs/TEST_REPORT.md) を参照。
- 自動ノード候補探索、UDP ホールパンチング、複数リレーの自動選択、クライアントの継続的な失効取得。
- 自由サービスのブラウザスクリプト隔離、WebRTC の自動シグナリング、ブラウザの永続 P2P ストレージ。現行 WebRTC は手動で交換した短期署名シグナル、単一ファイルと容量上限を利用。
- 本番用の鍵階層・ローテーション、独立セキュリティレビュー、実回線負荷試験、Windows／Linux インストーラーと署名済み配布物。Pexte チームによるライセンス・本番環境・一般公開の承認。
