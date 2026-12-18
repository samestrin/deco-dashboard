"""A stand-in for a Deco that speaks the same encrypted protocol, with its bad habits."""

from __future__ import annotations

import json
import re
import threading
import time
from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from tplink_deco_api.crypto import aes_decrypt, aes_encrypt

PASSWORD = "correct horse"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024)
NODES = [
    ("AA-00-00-00-00-01", "living_room", "192.168.68.1", "master"),
    ("AA-00-00-00-00-02", "office", "192.168.68.2", "slave"),
    ("AA-00-00-00-00-03", "garage", "192.168.68.3", "slave"),
]
NAMES = [
    "Laptop", "Phone", "File server", "Television", "Printer", "Thermostat",
    "Doorbell", "Tablet", "Work laptop", "Garage camera", "Kitchen speaker", "Game console",
]


def b64(text: str) -> str:
    return b64encode(text.encode()).decode()


def rsa_open(hex_text: str) -> str:
    data = bytes.fromhex(hex_text)
    blocks = [data[i:i + 128] for i in range(0, len(data), 128)]
    return b"".join(KEY.decrypt(block, padding.PKCS1v15()) for block in blocks).decode()


class FakeRouter:
    """Set the attributes to make it misbehave."""

    def __init__(self) -> None:
        self.clients = [{
            "mac": f"{'5A' if i in (1, 7) else '3C'}-11-22-33-44-{i:02X}",
            "ip": f"192.168.68.{50 + i * 3}",
            "name": b64(name),
            "connection_type": ["band5", "band6", "wired", "band2_4"][i % 4],
            "interface": "main",
            "client_type": "other",
            "online": i != 8,
            "node": NODES[i % 3][0],
        } for i, name in enumerate(NAMES)]
        self.reservations = [{"mac": "3C-11-22-33-44-02", "ip": "192.168.68.56"}]
        self.logins = 0
        self.adds = 0
        self.lag = 0.0  # seconds every answer takes
        self.silent: set[str] = set()  # lists ("default" or a node MAC) that never arrive
        self.cut: int | None = None  # answer with only this many devices
        self.expire = False  # end the session at the next request
        self.forget_writes = False  # say ok, save nothing
        self.refused_ip = ""  # answer IP_CONFLICT for this address
        router = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                data = json.dumps(router.answer(self.path, body)).encode()
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass  # the client gave up waiting

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.address = f"127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def answer(self, path: str, body: str) -> dict:
        form = path.split("form=")[1]
        numbers = KEY.public_key().public_numbers()
        key = [format(numbers.n, "0256x"), "010001"]
        if form == "auth":
            return {"result": {"key": key, "seq": 100}, "error_code": 0}
        if form == "keys":
            return {"result": {"password": key}, "error_code": 0}

        fields = parse_qs(body)
        secret, iv = re.match(r"k=(\d+)&i=(\d+)", rsa_open(fields["sign"][0])).groups()
        request = json.loads(aes_decrypt(secret, iv, fields["data"][0]))

        def sealed(**reply):
            return {"data": aes_encrypt(secret, iv, json.dumps(reply))}

        if form == "login":
            self.logins += 1
            if rsa_open(request["params"]["password"]) != PASSWORD:
                return sealed(error_code=-5002, result={})
            return sealed(error_code=0, result={"stok": "token"})
        time.sleep(self.lag)
        if self.expire:
            self.expire = False
            return {"success": False, "errorcode": "timeout"}  # what a real XE75 Pro says
        return self.admin(form, request, sealed)

    def admin(self, form: str, request: dict, sealed) -> dict:
        operation, params = request["operation"], request.get("params", {})
        if form == "device_list":
            return sealed(error_code=0, result={"device_list": [
                {"mac": m, "nickname": n, "device_ip": i, "role": r, "group_status": "connected"}
                for m, n, i, r in NODES
            ]})
        if form == "client_list" and operation == "read":
            target = params["device_mac"]
            if target in self.silent:
                time.sleep(1.5)
            rows = [c for c in self.clients if target in ("default", c["node"])]
            return sealed(error_code=0, result={"client_list": rows[:self.cut]})
        if form == "client_list":
            for change in params["client_list"]:
                for client in self.clients:
                    if client["mac"] == change["mac"]:
                        client["name"] = change["name"]
            return {"error_code": 0}

        if operation == "getlist":
            return sealed(error_code=0, result={
                "reservation_list": self.reservations, "reservation_list_max_count": 64,
            })
        if operation == "add":
            self.adds += 1
            if any(row["ip"] == self.refused_ip for row in params["reservation_list"]):
                return sealed(error_code="IP_CONFLICT")
        if not self.forget_writes:
            if operation == "add":
                self.reservations += params["reservation_list"]
            elif operation == "modify":
                for row in self.reservations:
                    if row["mac"] == params["original_mac"]:
                        row["ip"] = params["ip"]
            elif operation == "remove":
                gone = params["reservation_list"]
                self.reservations = [r for r in self.reservations if r["mac"] not in gone]
        return {"error_code": 0}
