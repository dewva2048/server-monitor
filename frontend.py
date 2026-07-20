#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
サーバ利用状況モニタ: フロントエンド (公開 Web)。Tailscale Funnel で公開するのはこのプロセスだけ。

- ダッシュボード (static/) の配信と閲覧用 API (GET /api/servers, /api/history) のみを持つ
- DB は読み取り専用 (PRAGMA query_only=ON)。トークンも持たないため、
  このプロセスが侵害されても書き込み・管理操作はできない
- 報告受信・管理 API は backend.py 側 (このプロセスには存在しない)

使い方:
    python3 frontend.py                # 127.0.0.1:8080 (Funnel の転送先)
    sudo tailscale funnel --bg 8080    # インターネットへ公開
"""
import argparse
import collections
import os
import sqlite3
import json
import threading
import time
from urllib.parse import urlparse, parse_qs

import common
from common import BaseHandler, ThreadingHTTPServer, VIEW_COOKIE_DAYS

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

LOGIN_MAX_FAILS = 5         # 同一IPの連続失敗がこの回数に達したら
LOGIN_LOCK_SEC = 60         # この秒数そのIPをロックする
GLOBAL_FAIL_WINDOW = 300    # 全体制限の集計窓 (秒)
GLOBAL_MAX_FAILS = 20       # 窓内の総失敗数がこれに達したら全体をロック
                            # (IPは偽装できるため、IP毎の制限だけでは不十分)

DB_PATH = ""

SETUP_PAGE = """<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>サーバ利用状況モニタ - 設定が必要です</title><link rel="icon" href="data:,">
<style>
body { background:#0d0d0d; color:#c3c2b7; font-family:system-ui,sans-serif; font-size:14px;
       min-height:100vh; display:flex; align-items:center; justify-content:center; }
.box { background:#1a1a19; border:1px solid rgba(255,255,255,.1); border-radius:12px;
       padding:32px 36px; width:min(520px, 92vw); line-height:1.8; }
h1 { font-size:16px; color:#fff; margin:0 0 10px; }
code { background:#0d0d0d; padding:1px 6px; border-radius:4px; font-size:12px; }
</style></head><body><div class="box"><h1>サーバ利用状況モニタ</h1>%s</div></body></html>"""

MSG_LEGACY = ("閲覧パスワードが旧形式で保存されているため、再設定が必要です。<br>"
              "管理者の方: 中央サーバ上で backend の管理 API から設定し直してください。<br>"
              "<code>curl -X POST http://127.0.0.1:8200/api/config -H \"X-Auth-Token: &lt;トークン&gt;\" "
              "-H \"Content-Type: application/json\" -d '{\"view_password\":\"...\"}'</code>")


class LoginLimiter:
    """ログイン試行制限。IP ごとの制限に加え、IP を偽装して回避されても効くよう
    全体の失敗回数でも制限する (ロック中も既存 Cookie での閲覧には影響しない)"""

    def __init__(self):
        self.lock = threading.Lock()
        self.state = {}                       # ip -> {"fails": int, "until": float}
        self.fail_times = collections.deque()  # 全体の失敗時刻

    def blocked_for(self, ip):
        now = time.time()
        with self.lock:
            while self.fail_times and self.fail_times[0] < now - GLOBAL_FAIL_WINDOW:
                self.fail_times.popleft()
            if len(self.fail_times) >= GLOBAL_MAX_FAILS:
                return int(self.fail_times[0] + GLOBAL_FAIL_WINDOW - now) + 1
            entry = self.state.get(ip)
            if entry and entry["until"] > now:
                return int(entry["until"] - now) + 1
        return 0

    def record(self, ip, ok):
        now = time.time()
        with self.lock:
            if ok:
                self.state.pop(ip, None)
                return
            self.fail_times.append(now)
            entry = self.state.setdefault(ip, {"fails": 0, "until": 0.0})
            entry["fails"] += 1
            if entry["fails"] >= LOGIN_MAX_FAILS:
                entry["fails"] = 0
                entry["until"] = now + LOGIN_LOCK_SEC
            if len(self.state) > 1000:  # 掃除
                self.state = {k: v for k, v in self.state.items()
                              if v["until"] > now or v["fails"] > 0}


LIMITER = LoginLimiter()


def open_db():
    """読み取り専用で開く。DB がまだ無ければ None (backend 未起動の状態)"""
    if not os.path.exists(DB_PATH):
        return None
    return common.connect_ro(DB_PATH)


def snapshot(db):
    servers = []
    for host, ts, payload, nickname in db.execute(
            "SELECT l.host, l.ts, l.payload, n.nickname FROM latest l"
            " LEFT JOIN nickname n ON n.host = l.host ORDER BY l.host"):
        try:
            data = json.loads(payload)
        except (TypeError, ValueError):
            continue
        if isinstance(data, dict):
            servers.append({"ts": ts, "nickname": nickname, "payload": data})
    return {"now": time.time(), "servers": servers}


def history(db, cfg, host, minutes):
    retention = common.cfg_num(cfg, "retention_days", common.RETENTION_DAYS, 1, 3650)
    minutes = max(5, min(int(retention * 24 * 60), minutes))
    cutoff = time.time() - minutes * 60
    rows = db.execute("SELECT ts, cpu, mem, gpu_util, gpu_mem FROM history"
                      " WHERE host = ? AND ts >= ? ORDER BY ts", (host, cutoff)).fetchall()
    return {"host": host, "now": time.time(),
            "points": [[round(r[0]), r[1], r[2], r[3], r[4]] for r in rows]}


class ViewHandler(BaseHandler):

    def _extra_headers(self):
        return (("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Content-Security-Policy",
                 "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                 "img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'"))

    def _serve_static(self, name):
        try:
            with open(os.path.join(STATIC_DIR, name), "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        except OSError:
            self._send(500, ("static/%s が見つかりません" % name).encode("utf-8"),
                       "text/plain; charset=utf-8")

    def _view_state(self, cfg):
        """'ok' 表示可 / 'login' 要ログイン / 'legacy' 要再設定。
        パスワード未設定なら誰でも閲覧可 (公開運用ではパスワード設定を推奨)"""
        pw_hash = cfg.get("view_password_hash")
        if not pw_hash:
            return "ok"
        if common.is_legacy_hash(pw_hash):
            return "legacy"
        key = common.cookie_key(cfg.get("db_secret") or "", pw_hash)
        return "ok" if common.cookie_valid(self.headers.get("Cookie"), key) else "login"

    def do_GET(self):
        db = None
        try:
            url = urlparse(self.path)
            db = open_db()
            cfg = common.read_config(db) if db else {}
            state = self._view_state(cfg)
            if url.path in ("/", "/index.html"):
                if state == "legacy":
                    self._send(200, (SETUP_PAGE % MSG_LEGACY).encode("utf-8"),
                               "text/html; charset=utf-8")
                elif state == "login":
                    self._serve_static("login.html")
                else:
                    self._serve_static("index.html")
            elif url.path == "/api/servers":
                if state != "ok":
                    return self._json(401, {"error": "login required"})
                self._json(200, snapshot(db) if db else {"now": time.time(), "servers": []})
            elif url.path == "/api/history":
                if state != "ok":
                    return self._json(401, {"error": "login required"})
                q = parse_qs(url.query)
                host = (q.get("host") or [""])[0]
                try:
                    minutes = int((q.get("minutes") or ["60"])[0])
                except ValueError:
                    return self._json(400, {"error": "minutes must be an integer"})
                if db:
                    self._json(200, history(db, cfg, host, minutes))
                else:
                    self._json(200, {"host": host, "now": time.time(), "points": []})
            else:
                self._json(404, {"error": "not found"})
        except sqlite3.OperationalError:
            # backend 初回起動前などテーブルが無い場合
            self._json(503, {"error": "database not ready"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self._internal_error()
        finally:
            if db:
                db.close()

    def do_POST(self):
        db = None
        try:
            if urlparse(self.path).path != "/login":
                return self._json(404, {"error": "not found"})
            ip = self._client_ip(trust_forwarded=True)
            wait = LIMITER.blocked_for(ip)
            if wait:
                return self._json(429, {"error": "too many attempts. retry after %d seconds" % wait})
            body = self._read_body(4096)
            if body is None:
                return
            form = parse_qs(body.decode("utf-8", "replace"))
            password = (form.get("password") or [""])[0]
            db = open_db()
            cfg = common.read_config(db) if db else {}
            pw_hash = cfg.get("view_password_hash")
            ok = (bool(pw_hash) and not common.is_legacy_hash(pw_hash)
                  and common.verify_view_password(password, pw_hash))
            LIMITER.record(ip, ok)
            self.send_response(303)
            if ok:
                key = common.cookie_key(cfg.get("db_secret") or "", pw_hash)
                cookie = "view=%s; Max-Age=%d; Path=/; HttpOnly; SameSite=Lax" \
                         % (common.make_cookie_value(key), VIEW_COOKIE_DAYS * 86400)
                if (self.headers.get("X-Forwarded-Proto") or "").lower() == "https":
                    cookie += "; Secure"
                self.send_header("Set-Cookie", cookie)
                self.send_header("Location", "/")
            else:
                time.sleep(0.3)  # 総当たり対策
                self.send_header("Location", "/?error=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self._internal_error()
        finally:
            if db:
                db.close()


def main():
    global DB_PATH
    ap = argparse.ArgumentParser(description="サーバ利用状況モニタ: フロントエンド (公開Web)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="待ち受けアドレス。Funnel 利用時は 127.0.0.1 のままでよい "
                         "(LAN へ直接公開するなら 0.0.0.0)")
    ap.add_argument("--port", type=int, default=8080, help="待ち受けポート (デフォルト 8080)")
    ap.add_argument("--db", default=os.path.join(BASE_DIR, "monitor.db"),
                    help="SQLite ファイルの場所 (backend.py と同じものを指定)")
    args = ap.parse_args()

    DB_PATH = args.db
    server = ThreadingHTTPServer((args.host, args.port), ViewHandler)
    print("[frontend] http://%s:%d/ で待ち受け中 (DB: %s, 読み取り専用)"
          % (args.host, args.port, args.db), flush=True)
    print("[frontend] 閲覧パスワード未設定の間は誰でも閲覧できます。"
          "公開する場合は管理APIの view_password で設定してください", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
