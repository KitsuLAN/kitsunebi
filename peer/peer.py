#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Пир узла Kitsunebi (Ш6д, Р233–Р235, Р244 KitsuLAN).

Узел — трекер и веб-сид, а этот процесс — его пир в рое: собирает отпущенную копию файла у
раздающих и проверяет раздающих пробой куска. Сам узел (Elixir) говорит с ним по внутренней сети:
HTTP с общим токеном в заголовке `Kitsunebi-Peer-Token` (`load_token`). Наружу — только порт пира
(6881 TCP и UDP): к нему подключаются домашние раздающие за NAT, адрес им подмешивает трекер узла.

- `POST /recall` — `{hash, torrent, peers}`: собрать файл (`torrent` — `.torrent` в base64, `peers` —
  `[[ip, port]]` раздающих из трекера). Повтор — только подключить новых раздающих.
- `GET /recall/{hash}` — ход сбора: `{progress, done, peers, seeds, size}`.
- `GET /recall/{hash}/stream` — файл по порядку, по мере прихода кусков; `Range: bytes=N-`.
- `DELETE /recall/{hash}` — убрать сбор вместе с файлом (узел уже забрал его к себе).
- `POST /probe` — `{torrent, ip, port}`: проба раздающего — отдельная сессия подключается только к
  нему, просит один случайный кусок и сверяет хеш. `{ok, reason}`.

Это прототип (Р234): потом — процесс на Rust над той же обёрткой libtorrent, что у Tauri-клиента.
"""

import base64
import hmac
import json
import os
import random
import re
import secrets
import shutil
import signal
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import libtorrent as lt

LISTEN = os.environ.get("KITSUNEBI_PEER_LISTEN", "0.0.0.0:6881")
API = os.environ.get("KITSUNEBI_PEER_API", "0.0.0.0:4300")
DIR = os.environ.get("KITSUNEBI_PEER_DIR", "/recall")
PROBE_TIMEOUT = 60
# Сколько ждать следующего куска потока, прежде чем оборвать ответ.
STALL_TIMEOUT = 60
# Сколько кусков вперёд потока просить срочно.
AHEAD = 8
HEX = re.compile(r"^[0-9a-f]{64}$")


def load_token():
    """Общий токен с узлом (Р306 KitsuLAN). Задан `KITSUNEBI_PEER_TOKEN` — он: пир и узел на разных
    машинах. Иначе пир при каждом запуске пишет новый случайный в `KITSUNEBI_PEER_TOKEN_FILE` на общем
    с узлом томе — как куки Tor и bitcoind; узел читает его при каждом обращении. Ни того ни другого —
    пир не запускается: API без токена открыт всем во внутренней сети."""
    token = os.environ.get("KITSUNEBI_PEER_TOKEN", "")
    if token:
        return token
    path = os.environ.get("KITSUNEBI_PEER_TOKEN_FILE", "")
    if not path:
        raise SystemExit("peer: нужен KITSUNEBI_PEER_TOKEN или KITSUNEBI_PEER_TOKEN_FILE")
    token = secrets.token_urlsafe(32)
    # Узел видит файл целиком или старый: запись рядом и замена.
    temporary = path + ".tmp"
    with open(temporary, "w") as file:
        file.write(token)
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)
    return token


TOKEN = load_token().encode()


def make_session(listen, extra=None):
    settings = {
        "listen_interfaces": listen,
        # Торренты приватные (Р216): пиры — только от узла.
        "enable_dht": False,
        "enable_lsd": False,
        # Порт открывает администратор (Р244), а не роутер по UPnP.
        "enable_upnp": False,
        "enable_natpmp": False,
        "allow_multiple_connections_per_ip": True,
        "user_agent": "Kitsunebi-peer/1",
        "alert_mask": lt.alert.category_t.error_notification
        | lt.alert.category_t.status_notification
        | lt.alert.category_t.piece_progress_notification,
    }
    settings.update(extra or {})
    return lt.session(settings)


session = make_session(LISTEN)
# Пробы — отдельной сессией: тот же торрент может одновременно собираться.
probe_session = make_session("0.0.0.0:0")
probe_lock = threading.Lock()
recalls = {}
recalls_lock = threading.Lock()


def torrent_info(encoded):
    return lt.torrent_info(lt.bdecode(base64.b64decode(encoded)))


def connect(handle, peers):
    for ip, port in peers:
        try:
            handle.connect_peer((ip, int(port)))
        except Exception as error:  # адрес не разобрать — следующий
            print("peer: не подключиться к раздающему:", type(error).__name__, flush=True)


def rebalance(limits=None):
    # The caller holds recalls_lock. Interactive recalls are unrestricted.
    jobs = [job for job in recalls.values() if job.get("limits")]
    if jobs:
        down, up = limits or jobs[0]["limits"]
        for job in jobs:
            job["limits"] = (down, up)
            job["handle"].set_download_limit(max(1, down // len(jobs)))
            job["handle"].set_upload_limit(max(1, up // len(jobs)))


def recall(body):
    limits = (body.get("background_down", 0), body.get("background_up", 0))
    if (not all(type(v) is int and 0 <= v <= 2_000_000_000 for v in limits)
            or bool(limits[0]) != bool(limits[1])):
        raise ValueError("background limits")
    hexhash = body["hash"]
    if not HEX.match(hexhash):
        raise ValueError("hash")
    swarm = body.get("swarm")
    with recalls_lock:
        job = recalls.get(hexhash)
        was_limited = job and job.get("limits")
        if job is None or (swarm and swarm != job["swarm"]):
            if job and job["handle"].status().is_seeding:
                return status(hexhash)
            params = lt.add_torrent_params()
            params.ti = torrent_info(body["torrent"])
            actual = str(params.ti.info_hashes().v1)
            if swarm and actual != swarm:
                raise ValueError("swarm")
            # Новый каталог для каждой попытки. Отложенная уборка прежнего
            # торрента не должна удалить уже начатую сборку другого имени.
            slot = secrets.token_hex(32) if swarm else hexhash
            params.save_path = os.path.join(DIR, slot)
            params.flags |= lt.torrent_flags.sequential_download
            handle = session.add_torrent(params)
            handle.replace_trackers([])
            old = job
            job = {"handle": handle, "ti": params.ti, "slot": slot,
                   "swarm": actual, "path": os.path.join(params.save_path, params.ti.files().file_path(0))}
            recalls[hexhash] = job
            if old:
                retire(old)
        # Repeated peer announcements do not change the allocation.
        if limits[0] and job.get("limits") != limits:
            job["limits"] = limits
            rebalance(limits)
        elif not limits[0] and was_limited:
            job.pop("limits", None)
            job["handle"].set_download_limit(0)
            job["handle"].set_upload_limit(0)
            rebalance()
        connect(job["handle"], body.get("peers", []))
        return status(hexhash)


def status(hexhash):
    job = recalls.get(hexhash)
    if job is None:
        return None
    s = job["handle"].status()
    return {
        "swarm": job["swarm"],
        "slot": job["slot"],
        "progress": s.progress,
        "done": s.is_seeding,
        "peers": s.num_peers,
        "seeds": s.num_seeds,
        "size": job["ti"].total_size(),
    }


def forget(hexhash):
    with recalls_lock:
        job = recalls.pop(hexhash, None)
        if job is not None:
            retire(job)
            if job.get("limits"):
                rebalance()


def retire(job):
    session.remove_torrent(job["handle"], lt.session.delete_files)
    directory = os.path.join(DIR, job["slot"])
    threading.Timer(5, shutil.rmtree, args=(directory,), kwargs={"ignore_errors": True}).start()


def stream(handler, hexhash, offset):
    job = recalls.get(hexhash)
    if job is None:
        handler.send_error(404)
        return
    size = job["ti"].total_size()
    if offset >= size:
        handler.send_response(416)
        handler.end_headers()
        return
    handler.send_response(206 if offset else 200)
    handler.send_header("Content-Length", str(size - offset))
    handler.end_headers()
    deadline = time.monotonic() + STALL_TIMEOUT
    requested = None
    while offset < size:
        # Переход на другое имя не меняет байтовое смещение HTTP-потока.
        # Старый handle нельзя снять между проверкой куска и чтением файла.
        with recalls_lock:
            job = recalls.get(hexhash)
            if job is None or job["ti"].total_size() != size:
                return
            handle, ti = job["handle"], job["ti"]
            piece_length = ti.piece_length()
            piece = offset // piece_length
            if requested != (job["slot"], piece):
                requested = (job["slot"], piece)
                for ahead in range(AHEAD):
                    if piece + ahead < ti.num_pieces() and not handle.have_piece(piece + ahead):
                        handle.set_piece_deadline(piece + ahead, 500 * (ahead + 1))
            data = None
            if handle.have_piece(piece):
                end = min((piece + 1) * piece_length, size)
                with open(job["path"], "rb") as file:
                    file.seek(offset)
                    data = file.read(end - offset)
                if len(data) != end - offset:
                    return
        if data is None:
            if time.monotonic() >= deadline:
                print("peer: поток встал на куске", piece, flush=True)
                return
            time.sleep(0.2)
            continue
        try:
            handler.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            return
        offset = end
        deadline = time.monotonic() + STALL_TIMEOUT


def probe(body):
    ti = torrent_info(body["torrent"])
    piece = random.randrange(ti.num_pieces())
    with probe_lock, tempfile.TemporaryDirectory() as directory:
        params = lt.add_torrent_params()
        params.ti = ti
        params.save_path = directory
        handle = probe_session.add_torrent(params)
        try:
            handle.replace_trackers([])
            handle.prioritize_pieces([7 if i == piece else 0 for i in range(ti.num_pieces())])
            handle.connect_peer((body["ip"], int(body["port"])))
            deadline = time.time() + PROBE_TIMEOUT
            while time.time() < deadline:
                for alert in probe_session.pop_alerts():
                    if isinstance(alert, lt.hash_failed_alert) and alert.piece_index == piece:
                        return {"ok": False, "reason": "hash_failed"}
                if handle.have_piece(piece):
                    return {"ok": True, "reason": "piece_verified", "piece": piece}
                time.sleep(0.2)
            reached = handle.status().num_peers > 0
            return {"ok": False, "reason": "no_piece" if reached else "unreachable"}
        finally:
            probe_session.remove_torrent(handle, lt.session.delete_files)


def drain_alerts(done):
    while not done.is_set():
        for alert in session.pop_alerts():
            if alert.category() & lt.alert.category_t.error_notification:
                print("peer:", type(alert).__name__, flush=True)
        done.wait(1)


class PeerServer(ThreadingHTTPServer):
    # Стандартный обработчик печатает адрес запроса и исключение целиком.
    def handle_error(self, request, client_address):
        print("peer: request failed", flush=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def authorized(self):
        if hmac.compare_digest(self.headers.get("Kitsunebi-Peer-Token", "").encode(), TOKEN):
            return True
        self.send_error(401)
        return False

    def json(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")

    def parts(self):
        return [part for part in self.path.split("?")[0].split("/") if part]

    def do_GET(self):
        parts = self.parts()
        if parts == ["health"]:
            return self.json(200, {"ok": True})
        if not self.authorized():
            return
        if len(parts) == 2 and parts[0] == "recall":
            found = status(parts[1])
            return self.json(200, found) if found else self.json(404, {"error": "not_found"})
        if len(parts) == 3 and parts[0] == "recall" and parts[2] == "stream":
            match = re.match(r"bytes=(\d+)-$", self.headers.get("Range", ""))
            return stream(self, parts[1], int(match.group(1)) if match else 0)
        self.json(404, {"error": "not_found"})

    def do_POST(self):
        if not self.authorized():
            return
        parts = self.parts()
        try:
            if parts == ["recall"]:
                return self.json(200, recall(self.body()))
            if parts == ["probe"]:
                return self.json(200, probe(self.body()))
        except (KeyError, ValueError, RuntimeError) as error:
            return self.json(400, {"error": "bad_request", "detail": type(error).__name__})
        self.json(404, {"error": "not_found"})

    def do_DELETE(self):
        if not self.authorized():
            return
        parts = self.parts()
        if len(parts) == 2 and parts[0] == "recall":
            forget(parts[1])
            return self.json(200, {"ok": True})
        self.json(404, {"error": "not_found"})


def main():
    stopping = False

    # Python здесь PID 1. В обработчике только ставим флаг, без блокировок
    # и без shutdown(), который ждёт выхода из цикла в том же потоке.
    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    os.makedirs(DIR, exist_ok=True)
    host, port = API.rsplit(":", 1)
    done = threading.Event()
    alerts = threading.Thread(target=drain_alerts, args=(done,), daemon=True)
    with PeerServer((host, int(port)), Handler) as server:
        server.timeout = 0.25
        alerts.start()
        print("peer: libtorrent", lt.__version__, "— пир на", LISTEN, ", API на", API, flush=True)
        try:
            while not stopping:
                server.handle_request()
        finally:
            done.set()
            alerts.join()


if __name__ == "__main__":
    main()
