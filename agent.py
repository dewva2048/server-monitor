#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
各サーバの CPU / RAM / GPU 利用状況を収集し、監視サーバへ定期送信するエージェント。
Linux 専用・Python 標準ライブラリのみで動く。GPU は nvidia-smi があるときだけ収集する。

使い方:
    python3 agent.py --server http://<監視サーバ>:8100 --token-file ~/.monitor_token
    (接続先は LAN の IP でも tailnet の MagicDNS 名でもよい)
"""
import argparse
import hashlib
import hmac
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request


def run(cmd, timeout=10):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          universal_newlines=True, timeout=timeout)


def to_num(s):
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


def read_cpu_times():
    with open("/proc/stat") as f:
        fields = [int(x) for x in f.readline().split()[1:]]
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)  # idle + iowait
    return idle, sum(fields)


def cpu_percent(prev, cur):
    d_idle, d_total = cur[0] - prev[0], cur[1] - prev[1]
    if d_total <= 0:
        return 0.0
    return round(min(100.0, max(0.0, 100.0 * (d_total - d_idle) / d_total)), 1)


def read_mem():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            key, _, rest = line.partition(":")
            try:
                info[key] = int(rest.split()[0])  # kB
            except (IndexError, ValueError):
                pass
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", total)
    used = total - avail
    return {
        "total_gb": round(total / 1048576, 1),
        "used_gb": round(used / 1048576, 1),
        "percent": round(100.0 * used / total, 1) if total else 0.0,
    }


def read_uptime():
    try:
        with open("/proc/uptime") as f:
            return int(float(f.read().split()[0]))
    except Exception:
        return None


def pid_user(pid):
    try:
        return pwd.getpwuid(os.stat("/proc/%d" % pid).st_uid).pw_name
    except Exception:
        return "?"


def read_gpus():
    if not shutil.which("nvidia-smi"):
        return []
    try:
        q = run(["nvidia-smi",
                 "--query-gpu=index,uuid,name,utilization.gpu,memory.used,memory.total",
                 "--format=csv,noheader,nounits"])
        if q.returncode != 0:
            return []
        gpus, by_uuid = [], {}
        for line in q.stdout.strip().splitlines():
            cols = [c.strip() for c in line.split(",")]
            if len(cols) < 6:
                continue
            gpu = {
                "index": int(to_num(cols[0]) or 0),
                "name": cols[2],
                "util": to_num(cols[3]),
                "mem_used_mb": to_num(cols[4]),
                "mem_total_mb": to_num(cols[5]),
                "procs": [],
            }
            gpus.append(gpu)
            by_uuid[cols[1]] = gpu
    except Exception as e:
        print("[agent] GPU情報の取得に失敗: %s" % e, file=sys.stderr, flush=True)
        return []
    # GPU を使っているプロセスと所有ユーザ
    try:
        p = run(["nvidia-smi",
                 "--query-compute-apps=gpu_uuid,pid,process_name,used_memory",
                 "--format=csv,noheader,nounits"])
        if p.returncode == 0:
            for line in p.stdout.strip().splitlines():
                cols = [c.strip() for c in line.split(",")]
                if len(cols) < 4:
                    continue
                gpu = by_uuid.get(cols[0])
                pid = to_num(cols[1])
                if gpu is None or pid is None:
                    continue
                name = os.path.basename(",".join(cols[2:-1]))  # パスに , を含む場合の保険
                gpu["procs"].append({
                    "pid": int(pid),
                    "user": pid_user(int(pid)),
                    "name": name[:40],
                    "mem_mb": to_num(cols[-1]),
                })
    except Exception:
        pass
    return gpus


def logged_in_users():
    try:
        r = run(["who"])
        if r.returncode != 0:
            return []
        return sorted({line.split()[0] for line in r.stdout.splitlines() if line.strip()})
    except Exception:
        return []


def collect(args, prev_cpu):
    cur_cpu = read_cpu_times()
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load = []
    payload = {
        "host": args.name,
        "interval": args.interval,
        "cpu": {"percent": cpu_percent(prev_cpu, cur_cpu),
                "cores": os.cpu_count() or 0,
                "load": load},
        "mem": read_mem(),
        "gpus": read_gpus(),
        "users": logged_in_users(),
        "uptime_sec": read_uptime(),
    }
    if args.nickname:
        payload["nickname"] = args.nickname
    return payload, cur_cpu


def send(url, token, payload):
    # トークンは送らず、トークンを鍵にした本文+時刻の HMAC 署名だけを送る
    # (盗聴されてもトークンは漏れず、改ざん・5分より古い再送も無効)
    data = json.dumps(payload).encode("utf-8")
    ts = str(int(time.time()))
    sig = hmac.new(token.encode("utf-8"),
                   (ts + "." + hashlib.sha256(data).hexdigest()).encode(),
                   "sha256").hexdigest()
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json",
                 "X-Auth-Timestamp": ts, "X-Auth-Signature": sig})
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


def main():
    ap = argparse.ArgumentParser(description="サーバ利用状況エージェント (各サーバで起動する)")
    ap.add_argument("--server", required=True,
                    help="監視サーバ backend の URL (例: http://192.168.1.10:8100 や "
                         "http://<tailscaleのMagicDNS名>:8100)")
    ap.add_argument("--token-file", default=None,
                    help="共有トークンを書いたファイル (推奨。chmod 600 にすること)")
    ap.add_argument("--token", default="",
                    help="共有トークン (非推奨: ps で他ユーザから見える。"
                         "--token-file か環境変数 MONITOR_TOKEN を推奨)")
    ap.add_argument("--name", default=socket.gethostname().split(".")[0],
                    help="サーバの識別名 (省略時はホスト名)")
    ap.add_argument("--nickname", default=None,
                    help="愛称の初期値 (監視サーバ側で未設定のときだけ反映される)")
    ap.add_argument("--interval", type=float, default=5.0,
                    help="送信間隔 秒 (デフォルト 5)")
    args = ap.parse_args()

    # トークンの解決。優先順: --token-file > 環境変数 > --token (非推奨)
    if args.token_file:
        try:
            with open(args.token_file) as f:
                args.token = f.read().strip()
        except OSError as e:
            sys.exit("トークンファイルを読めません: %s" % e)
    elif (os.environ.get("MONITOR_TOKEN") or "").strip():
        args.token = os.environ["MONITOR_TOKEN"].strip()
    elif args.token:
        print("[agent] 警告: --token はコマンドライン引数のため ps で他ユーザから見えます。"
              "--token-file (chmod 600) か環境変数 MONITOR_TOKEN を推奨します",
              file=sys.stderr, flush=True)
    if not args.token:
        sys.exit("トークンが未設定です。--token-file / 環境変数 MONITOR_TOKEN / --token "
                 "のいずれかで設定してください")

    if not os.path.exists("/proc/stat"):
        sys.exit("このエージェントは Linux 専用です (/proc が見つかりません)")
    args.interval = max(1.0, args.interval)
    url = args.server.rstrip("/") + "/api/report"

    prev_cpu = read_cpu_times()
    time.sleep(1)  # CPU 使用率は前回値との差分で出すため 1 秒待ってから開始
    print("[agent] '%s' として %s へ %.0f 秒間隔で送信します" % (args.name, url, args.interval), flush=True)
    while True:
        started = time.time()
        payload, prev_cpu = collect(args, prev_cpu)
        try:
            send(url, args.token, payload)
        except urllib.error.HTTPError as e:
            try:
                detail = e.read().decode("utf-8", "replace")[:200]
            except Exception:
                detail = ""
            print("[agent] サーバがエラーを返しました: %s %s %s" % (e.code, e.reason, detail),
                  file=sys.stderr, flush=True)
        except Exception as e:
            print("[agent] 送信失敗: %s" % e, file=sys.stderr, flush=True)
        time.sleep(max(1.0, args.interval - (time.time() - started)))


if __name__ == "__main__":
    main()
