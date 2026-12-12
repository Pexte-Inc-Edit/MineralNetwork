# MineralClient

MineralClient は MineralRoot の署名済みアドレス割り当てを使い、各ノードに IPv4 と IPv6 の WireGuard 経路を設定します。初期レベルは 5 です。WireGuard の経路にはプロファイルで指定された許可済みピアの IPv4 `/32` と IPv6 `/128` が入り、既存経路と競合するアドレスは拒否します。

## 前提

- Node.js 24 以上
- Linux では WireGuard が有効なカーネル、`ip`、`wg`、`nft`、トンネルを管理できる権限
- Windows 11 では [公式 WireGuard](https://www.wireguard.com/install/)、有効な Defender ファイアウォール、管理者 PowerShell。接続前に既存の広い着信許可ルールが仮想アダプターを対象にしないよう確認し、プロファイルに `"windowsPolicy": "firewall-reviewed"` を設定します。
- MineralRoot の運用者から入手したネットワーク ID と公開鍵

## 鍵とプロファイル

コマンドはリポジトリのルートから実行します。先に `.mineral` ディレクトリを作成します。鍵の作成時は既存ファイルを上書きしません。Windows の保存は同じユーザーの DPAPI で保護します。Linux の鍵ファイルは所有者専用です。

```text
node apps/mineral-client/client.mjs keygen .mineral/a.identity.json
node apps/mineral-client/client.mjs enroll .mineral/a.identity.json <root-origin> <network-id> <pinned-root-key> -
node apps/mineral-client/client.mjs profile .mineral/a.vpn.json .mineral/a.identity.json <root-origin> <network-id> <pinned-root-key> 5 51820 <peer-node-id>
node apps/mineral-client/client.mjs inspect .mineral/a.vpn.json .mineral/a.identity.json
```

`enroll` の最後の引数は、相手が到達できる下位ネットワークの `IP:UDPポート` を設定します。IPv6 は角括弧で囲みます。着信先を公開しない端末では `-` を使います。双方のプロファイルに相手を含め、少なくとも一方が直接到達できる環境では、WireGuard が直接暗号化通信を開始します。接続済みピアは 25 秒間隔の WireGuard keepalive を利用します。外部からの直接到達性を確保できない組み合わせには中継を指定できます。STUN による探索や UDP ホールパンチングは保留です。

`profile` に指定した各ピアの署名・ネットワーク ID・リース期限・階層を検証します。Level 1 は第3階層、Level 5 は第2階層のピアを使います。Level 2〜4 は両階層を許可します。各宛先の仮想 IP ごとに経路を設定します。ノードの探索と選定は運用者が行います。第3階層のピアだけを利用する端末は、事前に取得したプロファイルをオフラインで検証できます。

Linux ではプロファイルと鍵ファイルを管理者が管理するディレクトリに置き、管理者権限で実行します。Windows では鍵を作成したユーザーで管理者 PowerShell を開いて実行します。

```text
node apps/mineral-client/client.mjs run .mineral/a.vpn.json .mineral/a.identity.json
node apps/mineral-client/client.mjs status
```

`run` はフォアグラウンドで動作し、Ctrl+C で停止します。ファイルを原子的に置き換えると、既存のトンネルを停止して新しいポリシーを適用します。リースは有効期限を過ぎる前に `profile` で更新します。失効の取得はプロファイル更新時です。強制終了後にトンネル設定が残った場合は運用者が除去してください。

同じプロファイルを画面から操作するには、先に CLI の `run` を停止し、上記と同じ管理権限で下記を実行します。

```text
node apps/mineral-client/manager.mjs .mineral/a.vpn.json .mineral/a.identity.json
```

コンソールに出た `127.0.0.1` のセッション URL を、同じ端末の通常ユーザーのブラウザで開きます。画面から接続・切断し、仮想 IP、レベル、通信量、最終ハンドシェイクを確認できます。セッション URL は接続を操作できるので他者へ共有せず、管理プロセスを終了するときは Ctrl+C を使います。

## 着信と名前解決

`inbound` にサービスを追加すると、そのポートを指定ピアへ公開できます。サービスは自分の仮想 IP にバインドします。Ping の着信許可は `allowPing` で設定します。

```json
{
  "inbound": [{ "protocol": "tcp", "port": 8080, "nodeIds": ["<許可するノードID>"] }],
  "dns": {
    "system": true,
    "services": [{ "service": "hello", "protocol": "tcp", "port": 8080, "nodeId": "<ノードID>" }]
  }
}
```

`inspect` に表示される `*.free.mineral` ホスト名は署名済み Node ID から生成します。A と AAAA は仮想 IP を使い、SRV はローカルに登録したサービスに応答します。正規サイトでは `dns.sites` の `{record, nodeId}` で、署名済みサイトレコードを許可済み第2階層ノードへ対応付けられます。

`dns.system` を有効にすると、Linux は systemd-resolved、Windows は NRPT に `.mineral` と `.pexte` 用の設定を追加します。Linux では systemd-resolved のスタブか対応する NSS モジュールを利用してください。MineralDNS はゾーン外の問い合わせに REFUSED を返します。アプリ独自の DNS／DoH はアプリ側で管理してください。OS の DNS を変更せず試すには以下を実行します。

```text
node apps/mineral-client/client.mjs dns .mineral/a.vpn.json .mineral/a.identity.json 5353
```

## 中継の選択

中継を運営する場合は、MineralRoot の署名済みリース、対応する Ed25519 の ID、TLS 証明書、許可する参加者のリースを用意します。中継設定の `localLease` と `participants` にはリースの JSON オブジェクト、`pairs` には通信を許可する Node ID のペア、`rootPublicKey` と `networkId` には対象ネットワークの信頼情報を設定します。`host` と `port` で待受先を指定します。初期値は `127.0.0.1:9443` です。

```text
node apps/mineral-client/client.mjs relay <relay.json> <identity.json> <tls-cert.pem> <tls-key.pem>
```

両端の VPN プロファイルに `relay` を追加し、`lease` に中継者のリース、`host` と `port` に TLS 接続先、`peers` に相手の Node ID を指定します。中継は両端のノード鍵と割り当てを検証し、許可済みペアの間で暗号化済み WireGuard データグラムを転送します。クライアントは中継と最終ピア両方の階層を検査します。中継への再接続には TLS を使用します。直接経路との切り替えはプロファイルを更新して行います。

`relay.strategy` を `"fallback"` にすると、許可済みの直接経路を最初に選びます。最初の WireGuard ハンドシェイクが 8 秒以内に得られない場合や既存のハンドシェイクが 185 秒以上更新されない場合は、認証済み中継へ切り替えます。中継が切断された場合は設定済みの直接経路に戻ります。両端で同じ中継を許可してください。

TLS 秘密鍵は非公開の運用領域に保存してください。

## 試験

隔離した Linux 環境で、管理者がリポジトリのルートから次のコマンドを実行できます。

- `bash tests/network/linux-wireguard.sh` は実カーネルの WireGuard による IPv4／IPv6 の TCP・UDP、着信制御、Level 5 への切り替え、アダプターと経路の後始末を確認します。
- `MINERAL_TEST_RELAY=1 bash tests/network/linux-wireguard.sh` は隔離ルーターで直接 UDP を遮断し、手動設定した中継で同じ通信を確認します。
- `MINERAL_TEST_RELAY=2 bash tests/network/linux-wireguard.sh` は直接 UDP の遮断から中継への切り替え、中継停止から直接経路への復旧までを確認します。

上記の VPN 通信は Ubuntu 24.04 の WSL2 で確認しました。Windows の実アダプター、OS の分割名前解決設定、異なる物理回線間での接続は別途検証が必要です。
