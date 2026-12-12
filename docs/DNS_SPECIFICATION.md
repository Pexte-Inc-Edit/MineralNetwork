# MineralDNS

`.mineral` と `.pexte` を対象とする権威リゾルバ。署名済みノードリースに基づく自由サービス名 `NodeIDのBase32.free.mineral` は、仮想 IPv4 と IPv6 に対応する。SRV のサービスとポートは端末の構成で明示する。正規名は検証済みのサイト記録と対象第2階層ノードの組で設定する。

レベルが許可したノードだけを名前解決テーブルに入れ、リースや記録の残存有効期間を TTL に反映する。名前解決は TCP と UDP に応答する。ゾーン外への問い合わせには REFUSED を返し、公開 DNS に転送しない。

OS 連携は Linux の systemd-resolved または Windows の NRPT を利用する。ループバックの任意ポートでリゾルバを単体起動できる。対象 OS 上での split DNS の合格判定は保留。 [設定例](../apps/mineral-client/README.md)
