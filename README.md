# mta-bouncer

受信側 MTA のモック。宛先アドレスに応じてユーザー定義の SMTP レスポンスを返す
SMTP サーバーです。JSON のルールファイルを渡すだけで指定したコード/メッセージを
返してくれるので、実際のメールプロバイダーに接続することなく、送信側アプリの
バウンス処理コードパスを検証できます。

## できること

- 受信した SMTP セッションを受け付け、`RCPT TO` をルーティングキーとして扱う
- 受信者のローカル部を `--rules-file=path.json` で指定したルールに照合し、対応する
  SMTP レスポンスを返す
- マッチするルールがなければ、ユーザー定義の `fallback` ルールにフォールバック
- Go バイナリ単体で動作。ローカル / Kubernetes / GKE、および Cloudflare Spectrum /
  GCP NLB / AWS NLB のようなエッジ TLS 終端の裏でも同じバイナリで動きます

## クイックスタート

```sh
go run ./cmd/mta-bouncer \
  --rules-file=testdata/rules.example.json \
  --listen=:2525,starttls \
  --tls-self-signed
```

```sh
swaks --server 127.0.0.1:2525 --to notfound@x.test --from sender@x.test
# → 550 5.1.1 <notfound@x.test>: User unknown
```

## ルール JSON のスキーマ

```json
{
  "rules": [
    {
      "name": "notfound",
      "match": { "local_part": "notfound" },
      "phase": "rcpt",
      "response": {
        "code": 550,
        "enhanced_code": "5.1.1",
        "message": "{addr}: User unknown"
      }
    }
  ],
  "fallback": {
    "name": "success",
    "phase": "rcpt",
    "response": { "code": 250, "enhanced_code": "2.0.0", "message": "Ok" }
  }
}
```

### フィールド一覧

| フィールド                       | 説明                                                                                                                                                                                         |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rules[].name`                   | ログに出る安定識別子。必須。                                                                                                                                                                 |
| `rules[].match.local_part`       | マッチ対象のローカル部。必須。大文字小文字を区別せず、宛先側の `+tag` サフィックスは除去して比較。                                                                                           |
| `rules[].phase`                  | `rcpt` (デフォルト) は RCPT TO 中に応答を返す。`data` は RCPT を受理してから本文受信後 (`.` 受信時) に応答を返す。「メッセージが大きすぎる」など DATA 後にしか分からないエラーの再現に使う。 |
| `rules[].response.code`          | SMTP ステータスコード (200–599)。                                                                                                                                                            |
| `rules[].response.enhanced_code` | 任意。`x.y.z` 形式の拡張ステータス。                                                                                                                                                         |
| `rules[].response.message`       | レスポンス本文。`\n` で複数行 SMTP レスポンスになる。`{addr}` はランタイムで `<受信者>` に置換される。                                                                                       |
| `fallback`                       | 必須。`rule` と同じ構造 (ただし `match` は無視)。どのルールにもマッチしなかった場合に使われる。                                                                                              |

トップレベル/各ルールに未知のフィールドがあるとエラーになります (タイポ検知用)。

### 同梱の例

`testdata/rules.example.json` に 4 ルール (notfound / overquota / toolarge /
tempfail + 250 fallback) のスターターを置いてあります。これをコピーして
自分のシナリオに合わせて編集するのが想定の使い方です。

## 設定

すべてのフラグは `MTA_BOUNCER_<NAME>` 環境変数でも指定可能 (kebab → SCREAMING_SNAKE。
`--log-format` なら `MTA_BOUNCER_LOG_FORMAT`)。

| フラグ                               | デフォルト                    | 説明                                                                                                 |
| ------------------------------------ | ----------------------------- | ---------------------------------------------------------------------------------------------------- |
| `--rules-file=path`                  | (必須)                        | JSON ルールファイルへのパス。                                                                        |
| `--listen=addr,mode[,proxy]`         | (必須)                        | 複数指定可能。`mode` は `plain` / `starttls` / `tls`。`proxy` を付けると PROXY protocol ヘッダ必須。 |
| `--domain`                           | `mta-bouncer.local`           | ESMTP グリーティングのドメイン。                                                                     |
| `--tls-cert` / `--tls-key`           | —                             | ファイルパス。`--tls-reload` 設定に従って再読込される。                                              |
| `--tls-reload`                       | `fsnotify`                    | `fsnotify` / `sighup` / `off`。                                                                      |
| `--tls-min-version`                  | `1.2`                         | `1.2` / `1.3`。                                                                                      |
| `--tls-self-signed`                  | `false`                       | cert/key 未指定時に自己署名証明書を生成する開発用フォールバック。                                    |
| `--tls-self-signed-hosts`            | `localhost,mta-bouncer.test`  | 自己署名証明書の SAN。                                                                               |
| `--tls-self-signed-cache`            | `$XDG_CACHE_HOME/mta-bouncer` | 生成した証明書のキャッシュ先。                                                                       |
| `--proxy-trust`                      | —                             | PROXY ヘッダ送信を許可する CIDR のカンマ区切り。                                                     |
| `--max-message-bytes`                | `26214400` (25 MiB)           | DATA サイズ上限。                                                                                    |
| `--health-listen`                    | `:8080`                       | `/healthz` + `/readyz`。空文字で無効化。                                                             |
| `--log-format`                       | `json`                        | `json` / `text`。                                                                                    |
| `--log-level`                        | `info`                        | `debug` / `info` / `warn` / `error`。                                                                |
| `--read-timeout` / `--write-timeout` | `30` (秒)                     | SMTP コマンドごとのタイムアウト。                                                                    |

`MTA_BOUNCER_LISTEN` で複数指定するときはセミコロンで区切ります
(値の中にカンマを含むため):

```sh
MTA_BOUNCER_LISTEN=":25,starttls;:465,tls" \
MTA_BOUNCER_RULES_FILE=/etc/mta-bouncer/rules.json \
  mta-bouncer
```

## デプロイパターン

### パターン A — オリジン TLS

cert-manager の Secret / certbot の出力 / Vault のファイル等から証明書/鍵を
マウントします。`--tls-reload` でローテーション時の差し替えも無停止で拾います。

```sh
mta-bouncer \
  --rules-file=/etc/mta-bouncer/rules.json \
  --listen=:25,starttls \
  --listen=:587,starttls \
  --listen=:465,tls \
  --tls-cert=/etc/tls/tls.crt \
  --tls-key=/etc/tls/tls.key \
  --tls-reload=fsnotify
```

### パターン B — エッジ終端 + PROXY protocol

Cloudflare Spectrum / GCP NLB / AWS NLB がエッジで TLS を終端し、平文 +
PROXY ヘッダで転送するパターン。

```sh
mta-bouncer \
  --rules-file=/etc/mta-bouncer/rules.json \
  --listen=:25,plain,proxy \
  --proxy-trust=10.0.0.0/8,172.16.0.0/12
```

### パターン C — ローカル開発

```sh
mta-bouncer \
  --rules-file=testdata/rules.example.json \
  --listen=:2525,starttls \
  --tls-self-signed
```

クライアント側は、起動時にログ出力される SHA256 フィンガープリントを使って
証明書を信頼するか、検証をスキップしてください。

## プロジェクト構成

```
cmd/mta-bouncer/    main: CLI 解析 → 配線 → 起動 (logger と /healthz もここに同居)
rules/              JSON 駆動のルールエンジン
smtpd/              go-smtp Backend / Session、マルチリスナサーバー
config/             --listen のパース、env オーバーライド、バリデーション
tlsutil/            ファイルベース cert ローダ + reload + 自己署名
proxyproto/         PROXY protocol リスナラッパー
testdata/
  rules.example.json   スターター用ルール (4 ルール + fallback)
scripts/
  smoke.sh             example ルールでの汎用スモーク
```

## テスト

```sh
go test ./... -race
```

手動スモーク (`swaks` と `openssl` が必要):

```sh
./scripts/smoke.sh                            # 同梱の example ルールを使用
```
