#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
サーバ利用状況モニタ: バックエンド (非公開)。

2つのリスナーを持つ:
  - report リスナー (デフォルト 0.0.0.0:8100) … agent.py からの HMAC 署名付き報告を受信。
    LAN と tailnet のどちらからでも届く
  - admin リスナー (127.0.0.1:8200 固定)   … 管理 API。中央サーバに ssh して curl で叩く

DB (SQLite, WAL) への書き込みはこのプロセスだけが行う。公開用の frontend.py は読むだけ。

使い方:
    python3 backend.py --token-file /path/to/token.txt
"""
import argparse
import hashlib
import hmac
import json
import os
import threading
import time
from urllib.parse import urlparse

import common
from common import (MAX_BODY_BYTES, REPORT_TS_WINDOW, LOOPBACK,
                    BaseHandler, ThreadingHTTPServer)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

STORE = None
TOKEN = ""


class Store:
    """最新値 (メモリ + latest テーブル) と履歴 (history テーブル) の管理"""

    def __init__(self, db_path):
        self.lock = threading.Lock()
        self.db = common.connect_rw(db_path)
        common.ensure_schema(self.db)
        self.latest = {}        # host -> {"ts": float, "payload": dict, "ip": str}
        self.last_history = {}  # host -> 最後に履歴を記録した時刻
        self.last_cleanup = 0.0
        # 再起動しても前回の最新値 (オフライン表示) から始められるように読み戻す
        for host, ts, payload, ip in self.db.execute("SELECT host, ts, payload, ip FROM latest"):
            try:
                data = json.loads(payload)
                if isinstance(data, dict):
                    self.latest[host] = {"ts": ts, "payload": data, "ip": ip}
            except (TypeError, ValueError):
                pass
        self.nicknames = dict(self.db.execute("SELECT host, nickname FROM nickname"))
        cfg = common.read_config(self.db)
        self.history_interval = common.cfg_num(cfg, "history_interval_sec",
                                               common.HISTORY_INTERVAL_SEC, 1, 86400)
        self.retention_days = common.cfg_num(cfg, "retention_days",
                                             common.RETENTION_DAYS, 1, 3650)
        self.view_pw_hash = str(cfg["view_password_hash"]) if cfg.get("view_password_hash") else None
        self.secret = str(cfg.get("db_secret") or cfg.get("secret") or "")
        if not self.secret:  # Cookie 署名用の秘密。初回起動時に生成して保存
            self.secret = os.urandom(32).hex()
            self.db.execute("INSERT OR REPLACE INTO config VALUES ('db_secret', ?)", (self.secret,))
            self.db.commit()
        elif "db_secret" not in cfg:  # 旧キー名からの移行
            self.db.execute("INSERT OR REPLACE INTO config VALUES ('db_secret', ?)", (self.secret,))
            self.db.execute("DELETE FROM config WHERE key = 'secret'")
            self.db.commit()

    def report(self, payload, client_ip):
        host = payload["host"]
        # 愛称は payload とは別管理。エージェント指定の愛称は未設定のときだけ反映する
        nick = payload.pop("nickname", None)
        nick = nick.strip()[:64] if isinstance(nick, str) else ""
        now = time.time()
        gpus = payload.get("gpus")
        gpus = [g for g in gpus if isinstance(g, dict)] if isinstance(gpus, list) else []
        utils = [u for u in (common.num(g.get("util")) for g in gpus) if u is not None]
        gpu_util = round(sum(utils) / len(utils), 1) if utils else None
        mem_used = sum(common.num(g.get("mem_used_mb")) or 0 for g in gpus)
        mem_total = sum(common.num(g.get("mem_total_mb")) or 0 for g in gpus)
        gpu_mem = round(100.0 * mem_used / mem_total, 1) if mem_total else None
        with self.lock:
            self.latest[host] = {"ts": now, "payload": payload, "ip": client_ip}
            self.db.execute(
                "INSERT OR REPLACE INTO latest (host, ts, payload, ip) VALUES (?, ?, ?, ?)",
                (host, now, json.dumps(payload, ensure_ascii=False), client_ip))
            if nick and host not in self.nicknames:
                self.nicknames[host] = nick
                self.db.execute("INSERT OR REPLACE INTO nickname VALUES (?, ?)", (host, nick))
            if now - self.last_history.get(host, 0) >= self.history_interval:
                self.last_history[host] = now
                self.db.execute(
                    "INSERT INTO history VALUES (?, ?, ?, ?, ?, ?)",
                    (host, now, common.num(common.dget(payload, "cpu", "percent")),
                     common.num(common.dget(payload, "mem", "percent")), gpu_util, gpu_mem))
                if now - self.last_cleanup > 3600:
                    self.last_cleanup = now
                    self.db.execute("DELETE FROM history WHERE ts < ?",
                                    (now - self.retention_days * 86400,))
            self.db.commit()

    def delete(self, host):
        with self.lock:
            existed = self.latest.pop(host, None) is not None
            self.last_history.pop(host, None)
            self.nicknames.pop(host, None)
            existed = self.db.execute("DELETE FROM latest WHERE host = ?",
                                      (host,)).rowcount > 0 or existed
            self.db.execute("DELETE FROM history WHERE host = ?", (host,))
            self.db.execute("DELETE FROM nickname WHERE host = ?", (host,))
            self.db.commit()
        return existed

    def clear_history(self, host):
        """host の履歴だけ削除する (最新値・愛称は残る)。削除件数を返す。未知ホストは None"""
        with self.lock:
            known = host in self.latest
            deleted = self.db.execute("DELETE FROM history WHERE host = ?", (host,)).rowcount
            self.db.commit()
            if not known and deleted == 0:
                return None
            self.last_history.pop(host, None)  # 次の報告で即座に新しい履歴が始まるように
        return deleted

    def set_nickname(self, host, nickname):
        with self.lock:
            if host not in self.latest:
                return False
            if nickname:
                self.nicknames[host] = nickname
                self.db.execute("INSERT OR REPLACE INTO nickname VALUES (?, ?)", (host, nickname))
            else:  # 空文字は愛称の削除
                self.nicknames.pop(host, None)
                self.db.execute("DELETE FROM nickname WHERE host = ?", (host,))
            self.db.commit()
        return True

    def set_config(self, history_interval_sec=None, retention_days=None):
        with self.lock:
            if history_interval_sec is not None:
                self.history_interval = history_interval_sec
                self.db.execute("INSERT OR REPLACE INTO config VALUES ('history_interval_sec', ?)",
                                (str(history_interval_sec),))
            if retention_days is not None:
                self.retention_days = retention_days
                self.db.execute("INSERT OR REPLACE INTO config VALUES ('retention_days', ?)",
                                (str(retention_days),))
                # 保持日数を縮めた場合に即反映されるよう、その場で掃除する
                self.db.execute("DELETE FROM history WHERE ts < ?",
                                (time.time() - retention_days * 86400,))
            self.db.commit()

    def set_view_password(self, password):
        with self.lock:
            if password:
                self.view_pw_hash = common.hash_view_password(password)
                self.db.execute("INSERT OR REPLACE INTO config VALUES ('view_password_hash', ?)",
                                (self.view_pw_hash,))
            else:  # 空文字は閲覧制限の解除
                self.view_pw_hash = None
                self.db.execute("DELETE FROM config WHERE key = 'view_password_hash'")
            self.db.commit()


class ReplayCache:
    """受理済み署名を覚えて再送 (リプレイ) を拒否する"""

    def __init__(self, ttl):
        self.ttl = ttl
        self.seen = {}  # sig -> 受理時刻
        self.lock = threading.Lock()
        self.last_prune = 0.0

    def seen_before(self, sig):
        now = time.time()
        with self.lock:
            if now - self.last_prune > self.ttl:
                self.last_prune = now
                cutoff = now - self.ttl * 2
                self.seen = {s: t for s, t in self.seen.items() if t > cutoff}
            if sig in self.seen:
                return True
            self.seen[sig] = now
            return False


REPLAY = ReplayCache(REPORT_TS_WINDOW)


class ReportHandler(BaseHandler):
    """agent からの報告専用リスナー (LAN / tailnet)。/api/report 以外は存在しない"""

    def do_GET(self):
        try:
            self._json(404, {"error": "not found"})
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        try:
            if urlparse(self.path).path != "/api/report":
                return self._json(404, {"error": "not found"})
            body = self._read_body(MAX_BODY_BYTES)
            if body is None:
                return
            # HMAC 署名で認証する (トークン自体はネットワークに流れない)
            ts = self.headers.get("X-Auth-Timestamp") or ""
            sig = self.headers.get("X-Auth-Signature") or ""
            try:
                skew = abs(time.time() - int(ts))
            except ValueError:
                return self._json(401, {"error": "missing signature headers"})
            if skew > REPORT_TS_WINDOW:
                return self._json(401, {"error": "timestamp out of range "
                                                 "(エージェントとサーバの時計が%d秒以上ずれています)"
                                                 % REPORT_TS_WINDOW})
            good = hmac.new(TOKEN.encode("utf-8"),
                            (ts + "." + hashlib.sha256(body).hexdigest()).encode(),
                            "sha256").hexdigest()
            if not hmac.compare_digest(sig, good):
                return self._json(401, {"error": "bad signature"})
            if REPLAY.seen_before(sig):
                return self._json(401, {"error": "replay detected"})
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return self._json(400, {"error": "invalid json"})
            if not isinstance(payload, dict):
                return self._json(400, {"error": "payload must be an object"})
            host = str(payload.get("host") or "").strip()[:64]
            if not host:
                return self._json(400, {"error": "host is required"})
            payload["host"] = host
            STORE.report(payload, self.client_address[0])
            self._json(200, {"ok": True})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self._internal_error()


class AdminHandler(BaseHandler):
    """管理 API リスナー。ソケット自体が 127.0.0.1 バインドだが、念のため
    接続元チェックとプロキシヘッダ拒否も行う (誤公開事故への保険)"""

    def do_GET(self):
        try:
            self._json(404, {"error": "not found"})
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        try:
            path = urlparse(self.path).path
            if path not in ("/api/config", "/api/nickname", "/api/delete", "/api/clear_history"):
                return self._json(404, {"error": "not found"})
            if self.client_address[0] not in LOOPBACK:
                return self._json(403, {"error": "this API is allowed only from localhost"})
            if self._has_proxy_headers():
                return self._json(403, {"error": "this API is not allowed through a proxy/funnel"})
            body = self._read_body(MAX_BODY_BYTES)
            if body is None:
                return
            token = self.headers.get("X-Auth-Token") or ""
            if not hmac.compare_digest(token.encode("utf-8"), TOKEN.encode("utf-8")):
                return self._json(401, {"error": "invalid token"})
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return self._json(400, {"error": "invalid json"})
            if not isinstance(payload, dict):
                return self._json(400, {"error": "payload must be an object"})
            host = str(payload.get("host") or "").strip()[:64]
            if not host and path != "/api/config":
                return self._json(400, {"error": "host is required"})

            if path == "/api/config":
                # 記録間隔・保持日数・閲覧パスワードの参照/変更。DB に保存され再起動後も有効
                new = {}
                for key, lo, hi in (("history_interval_sec", 1, 86400),
                                    ("retention_days", 1, 3650)):
                    if key in payload:
                        v = payload[key]
                        if not isinstance(v, (int, float)) or isinstance(v, bool) or not lo <= v <= hi:
                            return self._json(400, {"error": "%s must be a number in [%d, %d]"
                                                             % (key, lo, hi)})
                        new[key] = v
                if "view_password" in payload:
                    vp = payload["view_password"]
                    if not isinstance(vp, str) or len(vp) > 128:
                        return self._json(400, {"error": "view_password must be a string (max 128 chars)"})
                    STORE.set_view_password(vp)
                STORE.set_config(new.get("history_interval_sec"), new.get("retention_days"))
                self._json(200, {"ok": True,
                                 "history_interval_sec": STORE.history_interval,
                                 "retention_days": STORE.retention_days,
                                 "view_password_set": bool(STORE.view_pw_hash)})
            elif path == "/api/nickname":
                nickname = payload.get("nickname")
                if nickname is not None and not isinstance(nickname, str):
                    return self._json(400, {"error": "nickname must be a string"})
                nickname = (nickname or "").strip()[:64]
                if STORE.set_nickname(host, nickname):
                    self._json(200, {"ok": True, "host": host, "nickname": nickname or None})
                else:
                    self._json(404, {"error": "unknown host"})
            elif path == "/api/clear_history":
                # 履歴のみ削除 (サーバの登録・最新値・愛称は残す)
                deleted = STORE.clear_history(host)
                if deleted is None:
                    self._json(404, {"error": "unknown host"})
                else:
                    self._json(200, {"ok": True, "host": host, "deleted_points": deleted})
            else:  # /api/delete : 登録済みサーバの削除 (最新値・履歴・愛称すべて)
                if STORE.delete(host):
                    self._json(200, {"ok": True, "deleted": host})
                else:
                    self._json(404, {"error": "unknown host"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self._internal_error()


def main():
    global STORE, TOKEN
    ap = argparse.ArgumentParser(description="サーバ利用状況モニタ: バックエンド (agent受信 + 管理API)")
    ap.add_argument("--report-host", default="0.0.0.0",
                    help="agent 報告の待ち受けアドレス (デフォルト 0.0.0.0 = LAN/tailnet 両方)")
    ap.add_argument("--report-port", type=int, default=8100,
                    help="agent 報告の待ち受けポート (デフォルト 8100)")
    ap.add_argument("--admin-port", type=int, default=8200,
                    help="管理 API のポート。127.0.0.1 固定バインド (デフォルト 8200)")
    ap.add_argument("--db", default=os.path.join(BASE_DIR, "monitor.db"),
                    help="SQLite ファイルの場所 (frontend.py と同じものを指定)")
    ap.add_argument("--token-file", default=None,
                    help="共有トークンを書いたファイル (推奨。chmod 600 にすること)")
    ap.add_argument("--token", default="",
                    help="共有トークン (非推奨: ps で他ユーザから見える)")
    args = ap.parse_args()

    TOKEN, source, warn = common.resolve_token(args.token_file, args.token)
    if not TOKEN:
        raise SystemExit("トークンが未設定です。--token-file / 環境変数 MONITOR_TOKEN / --token "
                         "のいずれかで設定してください")
    if warn:
        print("[backend] %s" % warn, flush=True)

    STORE = Store(args.db)
    if common.is_legacy_hash(STORE.view_pw_hash):
        print("[backend] 警告: 閲覧パスワードが旧形式です。/api/config の view_password で"
              "再設定するまでダッシュボードは表示されません", flush=True)

    admin = ThreadingHTTPServer(("127.0.0.1", args.admin_port), AdminHandler)
    threading.Thread(target=admin.serve_forever, daemon=True).start()
    report = ThreadingHTTPServer((args.report_host, args.report_port), ReportHandler)
    print("[backend] 報告受信: http://%s:%d/api/report (トークン: %s)"
          % (args.report_host, args.report_port, source), flush=True)
    print("[backend] 管理API: http://127.0.0.1:%d/ (DB: %s)" % (args.admin_port, args.db),
          flush=True)
    try:
        report.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
