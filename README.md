# サーバ利用状況モニタ

共同利用しているサーバ (各自が ssh して使う PC) の CPU / RAM / GPU の
利用状況を 1 か所に集めて、ブラウザから一覧できるようにするツールです。
ダッシュボードは Tailscale Funnel でインターネットに公開できます (遠隔からも閲覧可)。

```
[監視対象サーバ ×N]
  agent.py ──HMAC署名付き報告──▶ backend.py :8100 (LAN / tailnet)   ┐
                                 backend.py :8200 (管理API,         │ 非公開
                                              127.0.0.1のみ)        ┘
                                     │ 書き込み
                                  monitor.db (SQLite)
                                     │ 読み取り専用
[閲覧者] ◀──https (Tailscale Funnel)── frontend.py :8080 (公開)
```

- **frontend.py** (公開面) はダッシュボード配信と閲覧 API だけを持ち、DB へ書き込めず
  (SQLite の query_only)、トークンも持ちません。公開してよいのはこのプロセスだけです
- **backend.py** (非公開) が報告の受信・DB 書き込み・管理 API を担当します
- 依存ライブラリなし (Python 3.6 以上の標準ライブラリのみ)
- agent.py は **Linux 専用**。GPU は **NVIDIA (nvidia-smi)** のみ対応 (無ければ CPU/RAM のみ)

## ファイル構成

| ファイル | 置き場所 | 役割 |
|---|---|---|
| `backend.py` | 中央サーバ | 報告の受信 (:8100) と管理 API (:8200)。DB 書き込み担当 |
| `frontend.py` | 中央サーバ | ダッシュボード配信 (:8080)。DB 読み取り専用。Funnel の公開対象 |
| `common.py` | 中央サーバ | 両者の共通コード |
| `static/` | 中央サーバ | ダッシュボード / ログインページ (HTML) |
| `agent.py` | 監視したい各サーバ | 利用状況の収集・送信 (この 1 ファイルだけコピーすればよい) |
| `systemd/` `server-monitor.env.example` | 任意 | 常駐化用 |

## 1. 中央サーバを立てる

常時起動しているマシンを 1 台選び、このリポジトリ一式を置いて起動します:

```sh
# 共有トークン (agent との合言葉) を作る。ファイルに置き、自分だけ読めるようにする
python3 -c "import secrets; print(secrets.token_hex(24))" > token.txt
chmod 600 token.txt

python3 backend.py --token-file token.txt &
python3 frontend.py &
```

- トークンは `--token-file` (推奨) か環境変数 `MONITOR_TOKEN` で渡します。
  `--token 文字列` も使えますが、`ps` で他ユーザから見えるため非推奨です
- データは同じフォルダの `monitor.db` に保存されます (両プロセスとも `--db` で変更可。
  **必ず同じファイルを指定**し、同じユーザで起動してください)

次に閲覧パスワードを設定します。**未設定の間は誰でも閲覧できる**ので、
インターネットへ公開する前に必ず設定してください:

```sh
curl -X POST http://127.0.0.1:8200/api/config \
     -H "X-Auth-Token: $(cat token.txt)" -H "Content-Type: application/json" \
     -d '{"view_password":"閲覧者で共有するパスワード"}'
```

閲覧パスワードはトークンとは**別の文字列**にしてください (閲覧者に管理権限を与えないため)。

## 2. 各サーバでエージェントを動かす

監視したい各サーバに `agent.py` を 1 ファイルコピーして起動します:

```sh
scp agent.py user@gpu01:~/
ssh user@gpu01
echo '<共有トークン>' > ~/.monitor_token && chmod 600 ~/.monitor_token
python3 agent.py --server http://<中央サーバ>:8100 --token-file ~/.monitor_token
```

`--server` の接続先はどちらでも動きます:

- **LAN**: `http://192.168.x.x:8100` (中央サーバの LAN の IP)
- **tailnet**: `http://<中央サーバのMagicDNS名>:8100` または `http://100.x.y.z:8100`
  (エージェント側のサーバも tailnet に参加している場合。WireGuard で暗号化される)

tailnet 経由にする場合も、変更するのは **agent 側の `--server` の URL だけ**です
(backend は 0.0.0.0 で待ち受けており tailscale のインターフェースも含むため、
中央サーバ側の設定変更は不要)。

**root なしの userspace モード tailscale** (`tailscaled --tun=userspace-networking
--outbound-http-proxy-listen=localhost:7999` など) を使っている場合は、TUN デバイスが
無いため tailnet 宛の通信をそのプロキシ経由にします。agent.py は `http_proxy`
環境変数を自動で使うので、起動時に環境変数を足すだけです (コード変更不要):

```sh
http_proxy=http://127.0.0.1:7999 python3 agent.py --server http://100.x.y.z:8100 ...
```

systemd なら `Environment=http_proxy=http://127.0.0.1:7999` を [Service] に追加します
(`systemd/monitor-agent-user.service` にコメントとして記載)。

主なオプション: `--name` 識別名 (省略時はホスト名) / `--nickname` 愛称の初期値 /
`--interval` 送信間隔秒 (デフォルト 5)。

## 3. ダッシュボードを見る

- 中央サーバ上で確認: `http://127.0.0.1:8080/`
- LAN に直接公開したい場合: `frontend.py --host 0.0.0.0` で起動して `http://<中央サーバ>:8080/`

初回アクセス時に閲覧パスワードを入力します (ブラウザごとに初回のみ、90 日間有効。
パスワードを変更すると全員再ログイン)。表示内容: CPU / RAM / GPU 使用率・VRAM・
GPU 使用者・ログイン中ユーザ・履歴グラフ (1時間〜7日切替、ホバーで値表示)・オフライン検知。

## 4. インターネットに公開する (Tailscale Funnel)

中央サーバに [Tailscale](https://tailscale.com/) を導入します:

```sh
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up      # 表示される URL をブラウザで開いてログイン
tailscale ip -4        # このサーバの tailnet IP (100.x.y.z) を確認
```

その上で:

1. 管理コンソールで **MagicDNS** と **HTTPS Certificates** を有効化し、
   ACL (ポリシーファイル) で対象ノードに **funnel** 属性を許可する
   (例: `"nodeAttrs": [{"target": ["*"], "attr": ["funnel"]}]`)
2. 中央サーバで:

   ```sh
   sudo tailscale funnel --bg 8080
   tailscale funnel status        # 公開URLの確認
   ```

3. `https://<ホスト名>.<tailnet名>.ts.net/` にログインページが出れば成功。
   TLS は Tailscale が終端するので証明書の用意は不要です

インターネットに出したくない (tailnet 参加者だけに見せたい) 場合は、代わりに
`sudo tailscale serve --bg 8080` を使います。

> **注意**: funnel / serve に向けてよいのは **8080 (frontend) だけ**です。
> 8100 / 8200 (backend) は絶対に公開しないでください
> (万一のため 8200 は 127.0.0.1 バインド + プロキシ経由拒否の二重ガードがあります)。

> **userspace モードの tailscale を中央サーバで使う場合の注意**:
> userspace モードでは tailnet からの着信が**全ポート 127.0.0.1 宛に転送**されるため、
> 管理ポート 8200 も tailnet 参加者から「localhost 扱い」で届いてしまいます
> (トークン認証は引き続き必要なので即侵害ではありません)。tailnet に自分以外が
> いる場合は、Tailscale の ACL で中央サーバへの着信を 8100 (と閲覧用に使うなら
> 8080) だけに制限してください。

## 管理 API (backend :8200)

すべて「中央サーバに ssh して、その上から localhost + トークン」で実行します。
稼働中いつでも実行でき、再起動は不要です。

```sh
TOKEN=$(cat token.txt)
api() { curl -X POST "http://127.0.0.1:8200$1" -H "X-Auth-Token: $TOKEN" \
             -H "Content-Type: application/json" -d "$2"; }

api /api/config '{}'                                    # 現在の設定を見る
api /api/config '{"view_password":"新パスワード"}'       # 閲覧パスワード設定/変更 ("" で解除)
api /api/config '{"history_interval_sec":30,"retention_days":30}'  # 記録間隔・保持日数
api /api/nickname '{"host":"gpu01","nickname":"べんけい"}'  # 愛称の設定 ("" で削除)
api /api/clear_history '{"host":"gpu01"}'               # 履歴のみ削除 (登録・愛称は残る)
api /api/delete '{"host":"gpu01"}'                      # サーバの登録ごと削除
```

- 愛称: 識別は常に PC 名 (`--name`) で行い、愛称は表示用。カードには両方表示されます。
  agent の `--nickname` は「サーバ側で未設定のときだけ」反映される初期値です
- 削除: エージェントが動いたままだと数秒で再登録されるので、先に止めてください

### 記録間隔・保持日数の安全な範囲

| 設定 | 安全な範囲の目安 | 注意 |
|---|---|---|
| `history_interval_sec` | 30〜300 (推奨 60) | 10 未満は DB が急速に肥大しグラフ描画も重くなる。agent の送信間隔より短くしても意味がない |
| `retention_days` | 7〜60 (推奨 14) | **縮めた瞬間に範囲外の履歴が完全削除される (取り消し不可)**。事前に monitor.db のバックアップを |

## セキュリティ設計

| 面 | 対策 |
|---|---|
| 公開面の最小化 | 公開されるのは frontend のみ。DB 読み取り専用 (SQLite query_only)・トークン非保持。報告/管理エンドポイント自体が存在しない |
| 閲覧 | 共有パスワード + 署名付き Cookie (90日)。ハッシュは PBKDF2-SHA256 (20万回+salt)。ログイン失敗はIP毎 (連続5回で60秒) と全体 (5分に20回で一時ロック。IP偽装による回避対策) の二段で制限。パスワード変更で全 Cookie 即失効。未設定時は認証なし公開 |
| 報告 (agent) | HMAC 署名認証 (トークンは通信に流れない)。時計ずれ ±300 秒まで、**同一署名の再送 (リプレイ) は拒否**。tailnet 経由ならさらに WireGuard で暗号化 |
| 管理 API | 127.0.0.1 バインド + トークン + プロキシヘッダ検出時は拒否 |
| トークンの扱い | `--token-file` / 環境変数を推奨 (コマンドライン引数は `ps` で他ユーザに見える)。systemd は EnvironmentFile 方式 |

既知の割り切り: LAN 上の agent→backend は平文 HTTP です (署名により偽装・改ざん・
リプレイは不可だが、利用状況データ自体は同一ネットワーク上で見えうる)。気になる場合は
agent も tailnet 経由で送れば WireGuard で暗号化されます。

## 常駐化 (systemd)

中央サーバ:

```sh
sudo mkdir -p /opt/server-monitor
sudo cp -r backend.py frontend.py common.py agent.py static /opt/server-monitor/
sudo chown -R <あなたのユーザ> /opt/server-monitor
sudo cp server-monitor.env.example /etc/server-monitor.env
sudo chmod 600 /etc/server-monitor.env
sudoedit /etc/server-monitor.env        # MONITOR_TOKEN を実際の値に
# systemd/*.service の User を編集してから:
sudo cp systemd/monitor-backend.service systemd/monitor-frontend.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now monitor-backend monitor-frontend
```

各サーバ (エージェント) も同様に `systemd/monitor-agent.service` を使います
(`ExecStart` の URL と `/etc/server-monitor.env` を設定)。

**root 権限がない場合**は systemd ユーザユニット `systemd/monitor-agent-user.service` を
使います (`~/server-monitor/` に agent.py と token.txt を置く想定):

```sh
mkdir -p ~/server-monitor ~/.config/systemd/user
cp agent.py ~/server-monitor/
echo '<共有トークン>' > ~/server-monitor/token.txt && chmod 600 ~/server-monitor/token.txt
# monitor-agent-user.service の ExecStart の URL を編集してから:
cp systemd/monitor-agent-user.service ~/.config/systemd/user/monitor-agent.service
systemctl --user daemon-reload
systemctl --user enable --now monitor-agent
loginctl enable-linger        # ログアウト・再起動後も動かし続けるため (1回だけ)
journalctl --user -u monitor-agent -f   # ログ確認
```

`loginctl enable-linger` を忘れるとログアウト時に agent が止まるので注意してください。

## API リファレンス

閲覧系 (frontend :8080、ログイン Cookie 必要):

- `GET /api/servers` … 全サーバの最新値。`{"now": unix秒, "servers": [{"ts": 受信時刻,
  "nickname": 愛称またはnull, "payload": {agentの報告内容}}]}`
- `GET /api/history?host=gpu01&minutes=360` … 履歴。`points` は
  `[unix時刻, CPU%, RAM%, GPU平均使用率%, GPUメモリ%]` の配列 (GPU なしは null)
- `POST /login` … `password` フィールドの form POST。成功で Cookie 発行

スクリプトから閲覧系を使う場合:

```sh
curl -c cookie.txt -d "password=<閲覧パスワード>" https://<公開URL>/login
curl -b cookie.txt https://<公開URL>/api/servers
```

報告 (backend :8100):

- `POST /api/report` … ヘッダ `X-Auth-Timestamp` (unix秒) と `X-Auth-Signature`
  (`HMAC-SHA256(トークン, timestamp + "." + SHA256(本文))` の16進)。
  時計ずれ ±300 秒、同一署名の再送は 401

管理 (backend :8200、localhost のみ): 上の「管理 API」参照。

## トラブルシューティング

- **ダッシュボードに何も出ない** … 中央サーバ上で
  `curl -s http://127.0.0.1:8200/api/config -X POST -H "X-Auth-Token: $(cat token.txt)" -H "Content-Type: application/json" -d '{}'`
  で backend の生存確認 → agent 側のログ (`journalctl -u monitor-agent`) を確認
- **ログインが 429 になる** … ログイン失敗が続いたための一時ロック (IP毎: 60秒 /
  全体: 最大5分)。少し待ってから正しいパスワードで試す。ログイン済みの人の閲覧には影響しない
- **agent に「401 bad signature」** … トークン不一致。両側のトークンファイルを確認
- **agent に「401 timestamp out of range」** … 時計が 5 分以上ずれている。`timedatectl` で
  NTP 同期を確認
- **agent に「401 replay detected」が続く** … 通常は起きません。リバースプロキシ等が
  同一リクエストを再送していないか確認
- **GPU が表示されない** … そのサーバで `nvidia-smi` が実行できるか確認
- **Funnel の URL が開けない** … `tailscale funnel status` で 8080 への転送があるか、
  管理コンソールで funnel が許可されているかを確認
- **全データを消したい** … backend / frontend を止めて `monitor.db` を削除して再起動
