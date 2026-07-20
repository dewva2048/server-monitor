# -*- coding: utf-8 -*-
"""backend.py / frontend.py の共通コード (DB・設定・認証・HTTPの土台)"""
import hashlib
import hmac
import json
import os
import sqlite3
import time
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

# ↓ 2つは初期値。稼働中は管理 API (/api/config) で変更でき、変更値は DB に保存されて優先される
HISTORY_INTERVAL_SEC = 60      # 履歴 (グラフ用) を DB へ記録する間隔 (ホストごとに1点)
RETENTION_DAYS = 14            # 履歴の保持日数

MAX_BODY_BYTES = 1024 * 1024   # 受け付けるリクエスト本文の上限
VIEW_COOKIE_DAYS = 90          # 閲覧ログイン Cookie の有効日数
REPORT_TS_WINDOW = 300         # 報告署名のタイムスタンプ許容ずれ (秒)
PBKDF2_ITERATIONS = 200000     # 閲覧パスワードのハッシュ強度

LOOPBACK = ("127.0.0.1", "::1", "::ffff:127.0.0.1")

# リバースプロキシ / Funnel を経由したリクエストに付くヘッダ。
# 管理 API はこれが付いていたら拒否する (誤って管理ポートを公開してしまった事故への保険)
PROXY_HEADERS = (
    "Forwarded",
    "X-Forwarded-For",
    "X-Real-IP",
    "CF-Connecting-IP",
    "True-Client-IP",
    "Tailscale-User-Login",
    "Tailscale-User-Name",
)


def num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def dget(d, *keys):
    for k in keys:
        d = d.get(k) if isinstance(d, dict) else None
    return d


def cfg_num(cfg, key, default, lo, hi):
    try:
        v = float(cfg.get(key, default))
    except (TypeError, ValueError):
        return default
    if not lo <= v <= hi:
        return default
    return int(v) if float(v).is_integer() else v


def resolve_token(token_file, cli_token, env_name="MONITOR_TOKEN"):
    """トークンの解決。優先順: --token-file > 環境変数 > --token (非推奨)。
    戻り値: (token, 出所の説明, 警告メッセージ or None)。未設定なら token は空文字。"""
    if token_file:
        try:
            with open(token_file) as f:
                return f.read().strip(), "ファイル %s" % token_file, None
        except OSError as e:
            raise SystemExit("トークンファイルを読めません: %s" % e)
    env = (os.environ.get(env_name) or "").strip()
    if env:
        return env, "環境変数 %s" % env_name, None
    if cli_token:
        return (cli_token, "--token 引数",
                "警告: --token はコマンドライン引数のため ps で他ユーザから見えます。"
                "--token-file (chmod 600) か環境変数 %s を推奨します" % env_name)
    return "", "", None


# ---------------------------------------------------------------- DB

def connect_rw(path):
    db = sqlite3.connect(path, check_same_thread=False)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=5000")
    return db


def connect_ro(path):
    """読み取り専用接続。書き込みは SQLite レベルで拒否される (query_only)"""
    db = sqlite3.connect(path)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA busy_timeout=2000")
    return db


def ensure_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS latest ("
               " host TEXT PRIMARY KEY, ts REAL, payload TEXT, ip TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS history ("
               " host TEXT, ts REAL, cpu REAL, mem REAL, gpu_util REAL, gpu_mem REAL)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_history_host_ts ON history (host, ts)")
    db.execute("CREATE TABLE IF NOT EXISTS nickname (host TEXT PRIMARY KEY, nickname TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT)")
    try:  # 旧バージョンの DB には ip カラムが無い
        db.execute("ALTER TABLE latest ADD COLUMN ip TEXT")
    except sqlite3.OperationalError:
        pass
    db.commit()


def read_config(db):
    try:
        return dict(db.execute("SELECT key, value FROM config"))
    except sqlite3.OperationalError:  # テーブル未作成 (backend 未起動) など
        return {}


# ------------------------------------------------- 閲覧パスワード / Cookie

def hash_view_password(password):
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return "pbkdf2$%d$%s$%s" % (PBKDF2_ITERATIONS, salt.hex(), dk.hex())


def verify_view_password(password, stored):
    try:
        scheme, iters, salt, good = str(stored).split("$")
        if scheme != "pbkdf2":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), good)
    except (ValueError, AttributeError):
        return False


def is_legacy_hash(stored):
    """旧形式 (素の sha256 hex)。PBKDF2 では検証できないため再設定が必要"""
    return bool(stored) and "$" not in str(stored)


def cookie_key(db_secret, pw_hash):
    # パスワードハッシュを鍵導出に混ぜる → パスワード変更で全 Cookie が失効する
    return hmac.new(str(db_secret).encode(), str(pw_hash).encode(), "sha256").digest()


def make_cookie_value(key):
    expiry = str(int(time.time() + VIEW_COOKIE_DAYS * 86400))
    sig = hmac.new(key, expiry.encode(), "sha256").hexdigest()
    return "%s.%s" % (expiry, sig)


def cookie_valid(cookie_header, key):
    for part in (cookie_header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == "view":
            expiry, _, sig = value.partition(".")
            if not expiry.isdigit():
                return False
            good = hmac.new(key, expiry.encode(), "sha256").hexdigest()
            return hmac.compare_digest(sig, good) and int(expiry) > time.time()
    return False


# ---------------------------------------------------------------- HTTP

class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class BaseHandler(BaseHTTPRequestHandler):
    server_version = "Monitor/2.0"
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, format, *args):
        pass  # 数秒ごとの報告でログが埋まるため抑制

    def _extra_headers(self):
        return ()

    def _send(self, code, body, ctype):
        if code >= 400:
            self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in self._extra_headers():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _internal_error(self):
        traceback.print_exc()
        try:
            self._json(500, {"error": "internal server error"})
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_body(self, limit):
        """Content-Length を検証して本文を返す。不正なら 400 を送って None"""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if not 0 < length <= limit:
            self._json(400, {"error": "bad content length"})
            return None
        return self.rfile.read(length)

    def _has_proxy_headers(self):
        return any(self.headers.get(name) for name in PROXY_HEADERS)

    def _client_ip(self, trust_forwarded=False):
        """接続元 IP。trust_forwarded 時のみ、ソケットピアが loopback (= Funnel 等の
        ローカルプロキシ経由) なら X-Forwarded-For を採用する。
        先頭はクライアントが偽装できるため、直近の (信頼できる) プロキシが
        付けた末尾の値を使う"""
        peer = self.client_address[0]
        if trust_forwarded and peer in LOOPBACK:
            xff = self.headers.get("X-Forwarded-For")
            if xff:
                return xff.split(",")[-1].strip()[:64]
        return peer
