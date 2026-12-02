#!/usr/bin/env python3
"""Ember Dungeon LAN 2-Player Co-op HTTP + RFC 6455 WebSocket Server (stdlib only)."""

import argparse
import asyncio
import base64
import gzip
import hashlib
import ipaddress
import json
import os
import random
import secrets
import socket
import struct
import time

WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HTML_PATH = os.path.join(BASE_DIR, "ember_dungeon_coop.html")
LEADERBOARD_PATH = os.path.join(BASE_DIR, "leaderboard.json")
_HTML_CACHE = {"mtime": None, "raw": None, "gz": None}


def _load_leaderboard():
    try:
        if os.path.isfile(LEADERBOARD_PATH):
            with open(LEADERBOARD_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                return data[:20]
    except Exception:
        pass
    return []


def _save_leaderboard(entries):
    try:
        with open(LEADERBOARD_PATH, "w", encoding="utf-8") as f:
            json.dump(entries[:20], f, ensure_ascii=False)
    except Exception:
        pass


LEADERBOARD = _load_leaderboard()


def _get_html_payload(accept_gzip=False):
    if not os.path.isfile(HTML_PATH):
        return None, False
    mtime = os.path.getmtime(HTML_PATH)
    if _HTML_CACHE["mtime"] != mtime or _HTML_CACHE["raw"] is None:
        with open(HTML_PATH, "rb") as f:
            raw = f.read()
        _HTML_CACHE["mtime"] = mtime
        _HTML_CACHE["raw"] = raw
        _HTML_CACHE["gz"] = gzip.compress(raw, compresslevel=6)
    if accept_gzip:
        return _HTML_CACHE["gz"], True
    return _HTML_CACHE["raw"], False


def _detect_public_url(headers):
    env_pub = os.environ.get("PUBLIC_URL", "").strip().rstrip("/")
    if env_pub:
        return env_pub
    xf_host = headers.get("x-forwarded-host", "").split(",")[0].strip()
    host_hdr = xf_host or headers.get("host", "").strip()
    if not host_hdr:
        return ""
    host_only = host_hdr.split(":")[0].strip("[]").lower()
    if not host_only or host_only in ("localhost", "0.0.0.0"):
        return ""
    is_public = True
    try:
        ip_obj = ipaddress.ip_address(host_only)
        is_public = not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
    except ValueError:
        is_public = True
    if not is_public:
        return ""
    xf_proto = headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if xf_proto not in ("http", "https"):
        xf_proto = "https" if headers.get("x-forwarded-ssl") == "on" else "http"
    return f"{xf_proto}://{host_hdr}"


def get_lan_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.3)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
            ips.append(ip)
    except Exception:
        pass
    try:
        _, _, addr_list = socket.gethostbyname_ex(socket.gethostname())
        for ip in addr_list:
            if (
                ip
                and ip not in ips
                and not ip.startswith("127.")
                and not ip.startswith("169.254.")
                and ":" not in ip
            ):
                ips.append(ip)
    except Exception:
        pass
    return ips


class ClientConn:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.room_code = None
        self.role = None  # "host" or "guest"
        self.class_id = "sonic"
        self.closed = False
        self._write_lock = asyncio.Lock()

    async def send_json(self, obj):
        if self.closed:
            return
        try:
            payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            async with self._write_lock:
                if not self.closed:
                    await ws_send_frame(self.writer, 0x1, payload)
        except Exception:
            self.closed = True


ROOMS = {}  # code -> room state dict


def _cancel_grace_task(rm):
    task = rm.get("graceTask")
    if task and not task.done():
        task.cancel()
    rm["graceTask"] = None


def list_open_rooms():
    out = []
    for code, rm in ROOMS.items():
        if rm["host"] and not rm["host"].closed and rm["guest"] is None and not (rm.get("guestToken") and rm.get("guestDisconnectedAt", 0) > 0):
            out.append({
                "code": code,
                "hostClass": rm["hostClass"],
            })
    return out


async def ws_send_frame(writer, opcode, payload=b""):
    n = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    writer.write(bytes(header) + payload)
    await writer.drain()


async def ws_read_message(reader):
    """Read one complete WebSocket message (supports fragmented frames & control frames)."""
    fragments = []
    msg_opcode = None
    while True:
        hdr = await reader.readexactly(2)
        b1, b2 = hdr[0], hdr[1]
        fin = (b1 & 0x80) != 0
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F

        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]

        if length > 8 * 1024 * 1024:
            raise ValueError("WebSocket frame too large")

        mask_key = await reader.readexactly(4) if masked else b"\x00\x00\x00\x00"
        data = await reader.readexactly(length) if length > 0 else b""
        if masked and length > 0:
            data = bytes(data[i] ^ mask_key[i & 3] for i in range(length))

        if opcode == 0x8:  # Close
            return None, 0x8
        if opcode == 0x9:  # Ping
            return data, 0x9
        if opcode == 0xA:  # Pong
            continue

        if opcode != 0x0:
            msg_opcode = opcode
            fragments = [data]
        else:
            fragments.append(data)

        if fin:
            return b"".join(fragments), (msg_opcode if msg_opcode is not None else opcode)


async def _guest_reconnect_timeout(code, token):
    try:
        await asyncio.sleep(60.0)
        rm = ROOMS.get(code)
        if not rm:
            return
        if rm.get("guest") is None and rm.get("guestToken") == token:
            rm["guestToken"] = None
            rm["guestDisconnectedAt"] = 0.0
            rm["graceTask"] = None
            host = rm.get("host")
            if host and not host.closed:
                await host.send_json({"type": "peer_left", "reason": "timeout"})
    except asyncio.CancelledError:
        pass


async def leave_current_room(conn, unexpected=False):
    code = conn.room_code
    if not code or code not in ROOMS:
        conn.room_code = None
        conn.role = None
        return
    rm = ROOMS[code]
    if conn.role == "host" or rm.get("host") is conn:
        _cancel_grace_task(rm)
        guest = rm.get("guest")
        ROOMS.pop(code, None)
        conn.room_code = None
        conn.role = None
        if guest and not guest.closed:
            guest.room_code = None
            guest.role = None
            await guest.send_json({"type": "peer_left", "reason": "host_left"})
    elif rm.get("guest") is conn:
        rm["guest"] = None
        conn.room_code = None
        conn.role = None
        host = rm.get("host")
        if unexpected and host and not host.closed and rm.get("guestToken"):
            _cancel_grace_task(rm)
            rm["guestDisconnectedAt"] = time.time()
            rm["graceTask"] = asyncio.create_task(_guest_reconnect_timeout(code, rm["guestToken"]))
            await host.send_json({"type": "peer_disconnected", "graceSec": 60})
        else:
            _cancel_grace_task(rm)
            rm["guestToken"] = None
            rm["guestDisconnectedAt"] = 0.0
            if host and not host.closed:
                await host.send_json({"type": "peer_left", "reason": "guest_left"})


def generate_room_code():
    for _ in range(200):
        code = f"{random.randint(1000, 9999)}"
        if code not in ROOMS:
            return code
    return f"{random.randint(10000, 99999)}"


async def handle_ws_json(conn, msg):
    mtype = msg.get("type", "")
    if mtype == "ping":
        await conn.send_json({"type": "pong", "ts": msg.get("ts")})
        return

    if mtype == "create_room":
        await leave_current_room(conn)
        code = generate_room_code()
        cls_id = str(msg.get("classId") or "sonic")
        conn.class_id = cls_id
        conn.room_code = code
        conn.role = "host"
        ROOMS[code] = {
            "code": code,
            "host": conn,
            "guest": None,
            "hostClass": cls_id,
            "guestClass": "knight",
            "guestToken": None,
            "guestDisconnectedAt": 0.0,
            "graceTask": None,
            "started": False,
        }
        await conn.send_json({"type": "room_created", "code": code, "hostClass": cls_id})
        return

    if mtype == "list_rooms":
        await conn.send_json({"type": "rooms_list", "rooms": list_open_rooms()})
        return

    if mtype == "join_room":
        await leave_current_room(conn)
        req_code = str(msg.get("code") or "").strip()
        cls_id = str(msg.get("classId") or "knight")
        if not req_code:
            open_rms = list_open_rooms()
            if len(open_rms) == 1:
                req_code = open_rms[0]["code"]
            elif len(open_rms) == 0:
                await conn.send_json({"type": "error", "msg": "暂无可加入的房间，请让房主先创建房间"})
                return
            else:
                await conn.send_json({"type": "error", "msg": "当前有多个房间，请输入 4 位房间号"})
                return

        rm = ROOMS.get(req_code)
        if not rm or not rm.get("host") or rm["host"].closed:
            await conn.send_json({"type": "error", "msg": f"房间 {req_code} 不存在或已关闭"})
            return
        if (rm.get("guest") and not rm["guest"].closed) or (rm.get("guestToken") and rm.get("guestDisconnectedAt", 0) > 0):
            await conn.send_json({"type": "error", "msg": f"房间 {req_code} 已满（2/2）"})
            return

        _cancel_grace_task(rm)
        token = secrets.token_hex(8)
        conn.class_id = cls_id
        conn.room_code = req_code
        conn.role = "guest"
        rm["guest"] = conn
        rm["guestClass"] = cls_id
        rm["guestToken"] = token
        rm["guestDisconnectedAt"] = 0.0

        await conn.send_json({
            "type": "room_joined",
            "code": req_code,
            "hostClass": rm["hostClass"],
            "guestClass": cls_id,
            "token": token,
        })
        await rm["host"].send_json({
            "type": "peer_joined",
            "code": req_code,
            "guestClass": cls_id,
        })
        return

    if mtype == "reconnect_room":
        req_code = str(msg.get("code") or "").strip()
        req_token = str(msg.get("token") or "").strip()
        rm = ROOMS.get(req_code)
        if not rm or not rm.get("host") or rm["host"].closed or not req_token or rm.get("guestToken") != req_token:
            await conn.send_json({"type": "reconnect_failed", "msg": "重连已超时或房间已关闭"})
            return
        if rm.get("guest") and not rm["guest"].closed and rm["guest"] is not conn:
            await conn.send_json({"type": "reconnect_failed", "msg": "该席位已由其他连接接管"})
            return

        _cancel_grace_task(rm)
        rm["guest"] = conn
        rm["guestDisconnectedAt"] = 0.0
        conn.room_code = req_code
        conn.role = "guest"
        conn.class_id = rm["guestClass"]

        await conn.send_json({
            "type": "room_reconnected",
            "code": req_code,
            "hostClass": rm["hostClass"],
            "guestClass": rm["guestClass"],
            "token": req_token,
        })
        await rm["host"].send_json({
            "type": "peer_reconnected",
            "code": req_code,
        })
        return

    if mtype == "update_class":
        cls_id = str(msg.get("classId") or "sonic")
        conn.class_id = cls_id
        rm = ROOMS.get(conn.room_code)
        if not rm:
            return
        if conn.role == "host":
            rm["hostClass"] = cls_id
            peer = rm.get("guest")
        else:
            rm["guestClass"] = cls_id
            peer = rm.get("host")
        if peer and not peer.closed:
            await peer.send_json({"type": "peer_class", "classId": cls_id})
        return

    if mtype == "leave_room":
        await leave_current_room(conn, unexpected=False)
        await conn.send_json({"type": "left_room"})
        return

    if mtype.startswith("coop_"):
        rm = ROOMS.get(conn.room_code)
        if not rm:
            return
        if mtype == "coop_floor_init":
            rm["started"] = True
        peer = rm.get("guest") if conn.role == "host" else rm.get("host")
        if peer and not peer.closed:
            await peer.send_json(msg)


async def send_http_response(writer, status, content_type, body_bytes, extra_headers=None, head_only=False):
    lines = [
        f"HTTP/1.1 {status}",
    ]
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    lines.extend([
        f"Content-Length: {len(body_bytes)}",
        "Cache-Control: no-store, no-cache, must-revalidate",
        "Access-Control-Allow-Origin: *",
        "Connection: close",
    ])
    if extra_headers:
        lines.extend(extra_headers)
    hdr = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    writer.write(hdr if head_only else (hdr + body_bytes))
    await writer.drain()


async def handle_client(reader, writer, server_port):
    conn = None
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        return

    try:
        head_text = raw.decode("latin1")
        lines = head_text.split("\r\n")
        req_line = lines[0].split(" ")
        method = req_line[0].upper() if len(req_line) >= 1 else "GET"
        path = req_line[1].split("?")[0] if len(req_line) >= 2 else "/"

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if headers.get("upgrade", "").lower() == "websocket" and path.startswith("/ws"):
            ws_key = headers.get("sec-websocket-key", "")
            if not ws_key:
                await send_http_response(writer, "400 Bad Request", "text/plain", b"Missing Sec-WebSocket-Key")
                return
            accept_raw = hashlib.sha1((ws_key + WS_MAGIC).encode("ascii")).digest()
            accept_val = base64.b64encode(accept_raw).decode("ascii")
            handshake = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
            ).encode("ascii")
            writer.write(handshake)
            await writer.drain()

            conn = ClientConn(reader, writer)
            while True:
                data, opcode = await ws_read_message(reader)
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    async with conn._write_lock:
                        await ws_send_frame(writer, 0xA, data or b"")
                    continue
                if opcode == 0x1 and data is not None:
                    try:
                        msg = json.loads(data.decode("utf-8"))
                    except Exception:
                        continue
                    await handle_ws_json(conn, msg)
        else:
            if method == "OPTIONS":
                await send_http_response(
                    writer,
                    "204 No Content",
                    None,
                    b"",
                    extra_headers=[
                        "Access-Control-Allow-Methods: GET, POST, HEAD, OPTIONS",
                        "Access-Control-Allow-Headers: Content-Type",
                    ],
                    head_only=True,
                )
            elif path == "/api/leaderboard" and method == "POST":
                try:
                    clen = int(headers.get("content-length", "0"))
                except ValueError:
                    clen = 0
                if clen <= 0 or clen > 8192:
                    await send_http_response(writer, "400 Bad Request", "application/json", b'{"ok":false}')
                else:
                    raw_body = await asyncio.wait_for(reader.readexactly(clen), timeout=5.0)
                    try:
                        item = json.loads(raw_body.decode("utf-8"))
                    except Exception:
                        item = None
                    if not isinstance(item, dict):
                        await send_http_response(writer, "400 Bad Request", "application/json", b'{"ok":false}')
                    else:
                        clean = {
                            "victory": bool(item.get("victory")),
                            "floorNum": max(1, min(999, int(item.get("floorNum") or 1))),
                            "classId": str(item.get("classId") or "sonic")[:24],
                            "className": str(item.get("className") or "冒险者")[:24],
                            "diff": str(item.get("diff") or "normal")[:16],
                            "diffLabel": str(item.get("diffLabel") or "标准")[:16],
                            "kills": max(0, min(99999, int(item.get("kills") or 0))),
                            "bossKills": max(0, min(999, int(item.get("bossKills") or 0))),
                            "damage": max(0, min(99999999, int(item.get("damage") or 0))),
                            "coop": bool(item.get("coop")),
                            "date": str(item.get("date") or "")[:16],
                        }
                        LEADERBOARD.append(clean)
                        LEADERBOARD.sort(
                            key=lambda e: (1 if e["victory"] else 0, e["floorNum"], e["damage"]),
                            reverse=True,
                        )
                        del LEADERBOARD[20:]
                        _save_leaderboard(LEADERBOARD)
                        payload = json.dumps({"ok": True, "entries": LEADERBOARD}, ensure_ascii=False).encode("utf-8")
                        await send_http_response(writer, "200 OK", "application/json; charset=utf-8", payload)
            elif path == "/api/leaderboard" and method in ("GET", "HEAD"):
                payload = json.dumps({"ok": True, "entries": LEADERBOARD}, ensure_ascii=False).encode("utf-8")
                await send_http_response(
                    writer, "200 OK", "application/json; charset=utf-8", payload, head_only=(method == "HEAD")
                )
            elif method not in ("GET", "HEAD"):
                await send_http_response(writer, "405 Method Not Allowed", "text/plain", b"Method Not Allowed")
            elif path in ("/health", "/healthz"):
                payload = json.dumps(
                    {"ok": True, "rooms": len(ROOMS), "openRooms": len(list_open_rooms())},
                    ensure_ascii=False,
                ).encode("utf-8")
                await send_http_response(
                    writer, "200 OK", "application/json; charset=utf-8", payload, head_only=(method == "HEAD")
                )
            elif path == "/favicon.ico":
                await send_http_response(writer, "204 No Content", None, b"", head_only=True)
            elif path == "/api/info":
                payload = json.dumps(
                    {
                        "ips": get_lan_ips(),
                        "port": server_port,
                        "publicUrl": _detect_public_url(headers),
                        "rooms": list_open_rooms(),
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                await send_http_response(
                    writer, "200 OK", "application/json; charset=utf-8", payload, head_only=(method == "HEAD")
                )
            elif path in ("/", "/index.html", "/ember_dungeon_coop.html"):
                accept_gz = "gzip" in headers.get("accept-encoding", "").lower()
                body, is_gz = _get_html_payload(accept_gz)
                if body is None:
                    await send_http_response(writer, "404 Not Found", "text/plain; charset=utf-8", b"Missing ember_dungeon_coop.html")
                else:
                    extra = ["Content-Encoding: gzip", "Vary: Accept-Encoding"] if is_gz else None
                    await send_http_response(
                        writer,
                        "200 OK",
                        "text/html; charset=utf-8",
                        body,
                        extra_headers=extra,
                        head_only=(method == "HEAD"),
                    )
            else:
                await send_http_response(writer, "404 Not Found", "text/plain; charset=utf-8", b"Not Found")
    except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError, OSError):
        pass
    except Exception as exc:
        print(f"[Server Error] {exc}", flush=True)
    finally:
        if conn is not None:
            conn.closed = True
            await leave_current_room(conn, unexpected=True)
        try:
            writer.close()
        except Exception:
            pass


async def run_server(host, port):
    server = await asyncio.start_server(lambda r, w: handle_client(r, w, port), host, port)
    ips = get_lan_ips()
    pub_url = os.environ.get("PUBLIC_URL", "").strip().rstrip("/")
    print("=" * 60, flush=True)
    print("  🔥 余烬地牢 · 双人联机服务已启动（公网 / 局域网通用）", flush=True)
    print(f"  本机访问:   http://127.0.0.1:{port}/", flush=True)
    if pub_url:
        print(f"  公网入口:   {pub_url}/", flush=True)
    if ips:
        for ip in ips:
            print(f"  局域网联机: http://{ip}:{port}/", flush=True)
    else:
        print(f"  局域网联机: http://<你的本机IP>:{port}/", flush=True)
    print("  保持服务运行，在另一台电脑/手机浏览器打开上述地址即可异地或同网组队！", flush=True)
    print("=" * 60, flush=True)
    async with server:
        await server.serve_forever()


def main():
    default_host = os.environ.get("HOST", "0.0.0.0")
    default_port = int(os.environ.get("PORT", "8765"))
    parser = argparse.ArgumentParser(description="Ember Dungeon Co-op HTTP/WS Server")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", type=int, default=default_port)
    args = parser.parse_args()
    try:
        asyncio.run(run_server(args.host, args.port))
    except KeyboardInterrupt:
        print("\nServer stopped.", flush=True)


if __name__ == "__main__":
    main()
