#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = [
#   "tplink-deco-api @ git+https://github.com/roquerodrigo/tplink-deco-api@894bb9d0f186ae939080b05f44911ae1a03ba928",
# ]
# ///
"""Local dashboard for a TP-Link Deco mesh: every device in one list, with address reservations.

    uv run deco.py               start the dashboard
    uv run deco.py --list-all    print the Decos in the mesh and exit
    uv run deco.py --device "Guest Room"   load only the devices on that Deco
    uv run deco.py --remember    also save the password in the macOS Keychain
    uv run deco.py --forget      delete the saved password
    uv run deco.py --probe       list what this router's API answers (read-only)
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from base64 import b64decode
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tplink_deco_api import AddressReservation, DecoClient, endpoints
from tplink_deco_api.crypto import aes_decrypt
from tplink_deco_api.exceptions import DecoError, TransportError

VERSION = "0.1.0"
SCAN_SECONDS = 30  # pause between scans of the local network while the page is open
REFRESH_SECONDS = 300  # pause between reads of the router's device list; it is slow, so go easy
SETTINGS_SECONDS = 900  # how often to re-read Decos and reservations
SWEEP_SECONDS = 7200  # how often to ask every Deco which devices it has
GRACE_SECONDS = 900  # the router's list drops devices at random, so keep them this long
JOINED_SECONDS = 900  # how long a device is marked as just joined
KEYCHAIN_SERVICE = "deco-dashboard"
PAGE = Path(__file__).with_name("index.html")


class SessionExpired(DecoError):
    """The router dropped our login (it does this when the Deco app signs in)."""


class RouterRefused(DecoError):
    """The router answered a request with an error."""


class StrictDeco(DecoClient):
    """DecoClient that treats every non-zero or textual error as a failure.

    This router answers an expired session with {"success": false, "errorcode": "timeout"},
    so errors must not be assumed to be integers.
    """

    def _envelope(self, path, form, data):
        raw, keys = self._post_encrypted(path, form, data)
        body = raw
        if isinstance(raw.get("data"), str) and raw["data"]:
            body = json.loads(aes_decrypt(keys.aes_key, keys.aes_iv, raw["data"]))
        code = body.get("error_code") or body.get("errorcode")
        if code == "timeout":
            raise SessionExpired("The router ended the session.")
        if code or body.get("success") is False:
            raise RouterRefused(explain(code or body.get("msg") or "unknown error"))
        if "error_code" not in body and "errorcode" not in body and "result" not in body:
            raise RouterRefused("The router sent a reply this tool does not understand.")
        return body

    def request(self, path, form, data):
        result = self._envelope(path, form, data).get("result")
        return result if isinstance(result, dict) else {}

    def _request_raw(self, path, form, data):
        return self._envelope(path, form, data).get("result")


def explain(code) -> str:
    known = {
        "IP_CONFLICT": "That address is already in use.",
        "IP_CONFLICT_WITH_LAN_IP": "That address belongs to the router.",
        "IP_CONFLICT_WITH_RSVR_IP": "That address is already reserved for another device.",
    }
    return known.get(str(code), f"The router refused the request ({code}).")


def colon_mac(value) -> str:
    return str(value or "").replace("-", ":").upper()


def b64_text(value) -> str:
    """Names arrive base64-encoded; one odd name must not hide the whole list."""
    try:
        return b64decode(value, validate=True).decode()
    except (ValueError, TypeError):
        return str(value or "")


class Router:
    """Keeps a copy of the mesh, refreshed in the background.

    The Deco can take half a minute per request, so the page never waits for it: it reads
    this copy, and changes made by the user go ahead of background reads.
    """

    def __init__(self, host: str, username: str, password: str, timeout: float) -> None:
        self.host = host
        self.timeout = timeout
        self._args = (host, username, password)
        self._lock = threading.RLock()  # one request to the router at a time
        self._urgent = 0  # user actions waiting for the router
        self._deco: StrictDeco | None = None
        self._login_error = ""

        self._state = threading.RLock()  # guards everything below
        self.nodes: list[dict] = []
        self.clients: dict[str, dict] = {}
        self.reservations: dict[str, str] | None = None
        self.limit = 0
        self.located: dict[str, str] = {}  # device MAC -> node MAC, from the per-node lists
        self.likely: dict[str, str] = {}  # same, worked out because only one node stayed silent
        self.silent: Counter = Counter()  # node MAC -> times in a row it did not answer
        self.scanned: dict[str, str] | None = None  # MAC -> IP found on the local network
        self.hostnames: dict[str, str] = {}
        self._short_lists = 0
        self.warnings: dict[str, str] = {}
        self.error = ""
        self.step = ""
        self.read_at = 0.0
        self.version = 0

        self.only: list[str] = []  # node MACs to limit everything to
        self.joined: dict[str, float] = {}
        self._settings_at = 0.0

        self._wake = threading.Event()
        self._scan_now = threading.Event()
        self._swept_at: float | None = None
        self._page_seen = time.monotonic()

    # --- talking to the router ---

    def login(self) -> None:
        with self._lock:
            self._deco = None
            deco = StrictDeco(*self._args, timeout=self.timeout)
            try:
                deco.login()
            except DecoError as exc:
                # Remembered so that background reads never repeat a bad password
                # and lock the account out. Only the Reconnect button tries again.
                self._login_error = login_message(exc)
                raise RouterRefused(self._login_error) from exc
            self._login_error = ""
            self._deco = deco

    def _run(self, action, urgent=True):
        if urgent:
            with self._state:
                self._urgent += 1
        else:
            while self._urgent:
                time.sleep(0.1)
        try:
            with self._lock:
                if self._deco is None:
                    if self._login_error:
                        raise RouterRefused(self._login_error)
                    self.login()
                try:
                    return action(self._deco)
                except SessionExpired:
                    pass
                except TransportError as exc:
                    if exc.status_code != 403:
                        raise
                # The request was turned away before it ran, so one retry is safe.
                self.login()
                return action(self._deco)
        finally:
            if urgent:
                with self._state:
                    self._urgent -= 1

    # --- background reading ---

    def start(self) -> None:
        self._wake.set()
        threading.Thread(target=self._loop, daemon=True).start()
        threading.Thread(target=self._scan_loop, daemon=True).start()

    def refresh(self) -> None:
        """Asked for by the user. Each Deco's own list is left out: it takes minutes."""
        self._scan_now.set()
        self._wake.set()

    def reconnect(self) -> None:
        self.login()
        self.silent.clear()
        self._swept_at = None
        self.refresh()

    def _loop(self) -> None:
        while True:
            self._wake.wait(REFRESH_SECONDS)
            asked = self._wake.is_set()
            self._wake.clear()
            if not asked and time.monotonic() - self._page_seen > 60:
                continue  # nobody is looking
            try:
                self._read_all(asked)
                self._change(error="")
            except Exception as exc:  # the loop must survive anything the router sends
                self._change(error=tidy(exc))
            self._change(step="")

    def _scan_loop(self) -> None:
        problem = ""
        while True:
            if time.monotonic() - self._page_seen < 60 or self.scanned is None:
                try:
                    self._scan()
                    problem = ""
                except Exception as exc:
                    if str(exc) != problem:  # say it once, not every 30 seconds
                        problem = str(exc)
                        print(f"  Network scan failed: {exc}")
            self._scan_now.wait(SCAN_SECONDS)
            self._scan_now.clear()

    def _scan(self) -> None:
        found = scan_network(self.host)
        if found is None:
            return
        with self._state:
            nodes = {n["mac"] for n in self.nodes}
            addresses = {n["ip"] for n in self.nodes} | {self.host}
            found = {m: i for m, i in found.items() if m not in nodes and i not in addresses}
            first = self.scanned is None
            new = set(found) - set(self.scanned or {})
            if not first:
                for mac in new:
                    if not self.clients.get(mac, {}).get("online"):
                        self.joined[mac] = time.time()
                        print(f"  Joined (scan): {self.clients.get(mac, {}).get('name') or mac} {found[mac]}")
            if first or new or found != self.scanned:
                print(time.strftime("%H:%M:%S"), f"network scan: {len(found)} devices")
            self._change(scanned=found)
        for mac, ip in found.items():
            if mac not in self.clients and mac not in self.hostnames:
                self.hostnames[mac] = ""
                threading.Thread(target=self._look_up, args=(mac, ip), daemon=True).start()

    def _look_up(self, mac: str, ip: str) -> None:
        try:
            name = socket.gethostbyaddr(ip)[0]
        except OSError:
            return
        if name != ip:
            self.hostnames[mac] = name.removesuffix(".").removesuffix(".local").removesuffix(".lan")
            self._change()

    def _change(self, **values) -> None:
        with self._state:
            for name, value in values.items():
                setattr(self, name, value)
            self.version += 1

    def _timed(self, label: str, action):
        self._change(step=label)
        started = time.monotonic()
        try:
            result = self._run(action, urgent=False)
        except Exception as exc:
            print(f"  {label}: failed after {time.monotonic() - started:.1f}s, {tidy(exc)}")
            raise
        count = f"{len(result)} in " if isinstance(result, list) else ""
        print(f"  {label}: {count}{time.monotonic() - started:.1f}s")
        return result

    def _read_all(self, asked: bool) -> None:
        print(time.strftime("%H:%M:%S"), "reading from the router")
        stale = time.monotonic() - self._settings_at > SETTINGS_SECONDS
        everything = asked or stale or not self.nodes or self.reservations is None
        if everything:
            self._change(nodes=self._timed("Decos", self._read_nodes))
        warnings: dict[str, str] = {}
        full = True
        if self.only:
            self._read_only(warnings)
        else:
            try:
                rows = self._timed("All devices", lambda d: self._read_clients(d, "default"))
                self._set_clients({c["mac"]: c for c in rows})
            except DecoError:
                if self._login_error:
                    raise
                full = False
                warnings["all"] = "The router did not return the full list, so offline devices may be missing."
        if everything:
            try:
                self._timed("Reservations", self._read_reservations)
                self._settings_at = time.monotonic()
            except DecoError:
                if self._login_error:
                    raise
                warnings["reserved"] = "The router did not return its reservations."
        self._change(warnings=dict(warnings))
        if self.only:
            return

        if not full or self._swept_at is None or time.monotonic() - self._swept_at > SWEEP_SECONDS:
            self._sweep(warnings, full)

    def _set_clients(self, found: dict[str, dict]) -> None:
        """Merge a new list into the old one; a device missing from one list is not gone."""
        now = time.time()
        with self._state:
            before = {m for m, c in self.clients.items() if c["online"]}
            online = sum(c["online"] for c in found.values())
            short = online < len(before) / 2 and self._short_lists < 3
            self._short_lists = self._short_lists + 1 if short else 0
            if short:
                print(f"  That list is incomplete ({online} online, {len(before)} before), keeping the old one.")
            merged = dict(found)
            for mac, client in found.items():
                client["seen"] = now if client["online"] else 0
                if client["online"] and mac not in before and self.read_at and mac not in (self.scanned or {}):
                    self.joined[mac] = now
                    print(f"  Joined: {client['name'] or mac} {client['ip']}")
            for mac, old in self.clients.items():
                if mac in found and found[mac]["online"]:
                    continue
                if old["online"] and (short or now - old["seen"] < GRACE_SECONDS):
                    merged[mac] = old
                elif mac not in found:
                    merged[mac] = {**old, "online": False}
            self._change(clients=merged, read_at=now)

    def _read_only(self, warnings: dict[str, str]) -> None:
        """Read just the chosen Decos."""
        found: dict[str, dict] = {}
        answered = 0
        for node in [n for n in self.nodes if n["mac"] in self.only]:
            target = node["mac"].replace(":", "-")
            try:
                rows = self._timed(node["name"], lambda d, t=target: self._read_clients(d, t))
            except DecoError:
                if self._login_error:
                    raise
                warnings[node["mac"]] = (
                    f"{node['name']} did not return its device list. Run without --device to find its devices by scan."
                )
                continue
            answered += 1
            for client in rows:
                found[client["mac"]] = client
                self.located[client["mac"]] = node["mac"]
        if answered:
            self._set_clients(found)

    def _sweep(self, warnings: dict[str, str], full: bool) -> None:
        """Ask each Deco for its own list, which shows where devices are attached."""
        places: dict[str, set[str]] = {}
        answered = 0
        failed = []
        for node in self.nodes:
            if self.silent[node["mac"]] >= 2:
                failed.append(node)  # asking again only ties the router up for a minute
                warnings[node["mac"]] = silent_note(node["name"])
                continue
            target = node["mac"].replace(":", "-")
            try:
                rows = self._timed(node["name"], lambda d, t=target: self._read_clients(d, t))
            except DecoError:
                if self._login_error:
                    raise
                self.silent[node["mac"]] += 1
                failed.append(node)
                warnings[node["mac"]] = silent_note(node["name"])
                self._change(warnings=dict(warnings))
                continue
            answered += 1
            self.silent[node["mac"]] = 0
            with self._state:
                for client in rows:
                    client["seen"] = time.time() if client["online"] else 0
                    known = self.clients.get(client["mac"])
                    if known is None or client["online"]:
                        self.clients[client["mac"]] = client
                    if client["online"]:
                        places.setdefault(client["mac"], set()).add(node["mac"])
                        if len(places[client["mac"]]) == 1:
                            self.located[client["mac"]] = node["mac"]
                        else:
                            self.located.pop(client["mac"], None)
                if not full:
                    self.read_at = time.time()
                self.version += 1
        if not answered and not full:
            raise RouterRefused(
                f"The router did not return any device list within {self.timeout:.0f} seconds. "
                "Close the Deco app and press Reconnect. If it keeps happening, restart the main Deco."
            )
        with self._state:
            self._swept_at = time.monotonic()
            online = {m for m, c in self.clients.items() if c["online"]} | set(self.scanned or {})
            lone = failed[0]["mac"] if len(failed) == 1 else None
            self.likely = {m: lone for m in online - set(places)} if lone else {}
            self.version += 1

    @staticmethod
    def _read_nodes(deco: StrictDeco) -> list[dict]:
        found = deco.request("admin/device", "device_list", {"operation": "read"})
        nodes = []
        for item in objects(found, "device_list"):
            name = b64_text(item.get("custom_nickname")) or str(item.get("nickname") or "")
            name = name.replace("_", " ").strip()
            nodes.append({
                "mac": colon_mac(item.get("mac")),
                "name": (name.capitalize() if name.islower() else name) or "Deco",
                "ip": str(item.get("device_ip") or ""),
                "main": item.get("role") == "master",
                "online": item.get("group_status") != "disconnected",
            })
        return nodes

    @staticmethod
    def _read_clients(deco: StrictDeco, node: str) -> list[dict]:
        reply = deco.request(
            "admin/client", "client_list",
            {"operation": "read", "params": {"device_mac": node}},
        )
        return [{
            "mac": colon_mac(c.get("mac")),
            "name": b64_text(c.get("name")),
            "ip": str(c.get("ip") or ""),
            "type": str(c.get("client_type") or ""),
            "link": str(c.get("connection_type") or c.get("wire_type") or ""),
            "network": str(c.get("interface") or ""),
            "online": bool(c.get("online")),
        } for c in objects(reply, "client_list")]

    def _read_reservations(self, deco: StrictDeco) -> dict[str, str]:
        table = deco.address_reservations.get_table()
        rows = {r.mac: r.ip for r in table.reservations}
        self._change(reservations=rows, limit=table.max_count)
        return rows

    # --- what the page sees ---

    def view(self) -> dict:
        self._page_seen = time.monotonic()
        with self._state:
            node_macs = {n["mac"] for n in self.nodes}
            devices = []
            scanned = self.scanned or {}
            # Limited to some Decos, devices from elsewhere would only be clutter.
            extra = {} if self.only else {**(self.reservations or {}), **scanned}
            for mac in {**self.clients, **extra}:
                if mac in node_macs:
                    continue
                client = self.clients.get(mac)
                device = client or {
                    "mac": mac, "name": self.hostnames.get(mac, ""), "ip": "", "type": "",
                    "link": "", "network": "", "online": False, "seen": 0,
                }
                online = device["online"] or mac in scanned
                place = self.located.get(mac, "") if online else ""
                guess = self.likely.get(mac, "") if online and not place else ""
                age = time.time() - device["seen"]
                devices.append({
                    **device,
                    "ip": scanned.get(mac) or device["ip"],
                    "online": online,
                    "node": place or guess,
                    "likely": bool(guess),
                    "listed": client is not None,
                    "seen": device["seen"] if online and mac not in scanned and age > REFRESH_SECONDS * 1.5 else 0,
                    "reserved": (self.reservations or {}).get(mac, ""),
                    "joined": online and time.time() - self.joined.get(mac, 0) < JOINED_SECONDS,
                })
            return {
                "version": self.version, "step": self.step, "error": self.error,
                "nodes": [n for n in self.nodes if not self.only or n["mac"] in self.only],
                "only": bool(self.only), "devices": devices,
                "reserved": None if self.reservations is None else len(self.reservations),
                "limit": self.limit, "warnings": list(self.warnings.values()), "time": self.read_at,
            }

    # --- changes made by the user ---

    def reserve(self, items: list[tuple[str, str]]) -> dict:
        if self.reservations is None:
            self._run(self._read_reservations)
        failed: dict[str, str] = {}
        wanted: dict[str, str] = {}
        with self._state:
            current = dict(self.reservations or {})
            own = {n["ip"] for n in self.nodes} | {self.host}
        for mac, ip in items:
            mac = colon_mac(mac)
            holder = next((m for m, i in {**current, **wanted}.items() if i == ip and m != mac), None)
            try:
                ip = str(ipaddress.IPv4Address(ip))
            except ValueError:
                failed[mac] = "Enter an address like 192.168.68.50."
                continue
            if ip in own:
                failed[mac] = "A Deco uses that address."
            elif holder:
                failed[mac] = f"{ip} is already reserved for {holder}."
            else:
                wanted[mac] = ip

        changes = {m: i for m, i in wanted.items() if m in current and current[m] != i}
        for mac, ip in changes.items():
            self._write(failed, [mac], lambda d, m=mac, i=ip: d.address_reservations.modify(
                AddressReservation(m, current[m]), AddressReservation(m, i)))
        added = {m: i for m, i in wanted.items() if m not in current}

        def add(rows):
            entries = [{"mac": m.replace(":", "-"), "ip": i} for m, i in rows.items()]
            return lambda d: d.request(
                "admin/client", "addr_reservation",
                {"operation": "add", "params": {"reservation_list": entries}},
            )

        if added:
            errors: dict[str, str] = {}
            self._write(errors, list(added), add(added))
            if len(added) == 1:
                failed.update(errors)
            else:
                # One bad entry may sink the whole batch, so try what is missing one by one.
                saved = self._run(self._read_reservations)
                for mac, ip in added.items():
                    if saved.get(mac) != ip:
                        self._write(failed, [mac], add({mac: ip}))
        pending = {m: i for m, i in wanted.items() if m not in failed}
        if pending:
            saved = self._confirm(lambda rows: all(rows.get(m) == i for m, i in pending.items()))
            for mac, ip in pending.items():
                if saved.get(mac) != ip:
                    failed[mac] = "The router accepted the change but did not save it."
        return {"failed": failed}

    def _write(self, failed: dict[str, str], macs: list[str], action) -> None:
        """Send one change. After a timeout the change may still have been made,
        so that is left for the read-back to decide."""
        try:
            self._run(action)
        except DecoError as exc:
            if "timed out" in str(exc).lower():
                return
            if self._login_error:
                raise
            failed.update({m: tidy(exc) for m in macs})

    def release(self, mac: str) -> None:
        failed: dict[str, str] = {}
        mac = colon_mac(mac)
        self._write(failed, [mac], lambda d: d.address_reservations.remove(mac))
        if failed:
            raise RouterRefused(failed[mac])
        if mac in self._confirm(lambda rows: mac not in rows):
            raise RouterRefused("The router accepted the change but did not save it.")

    def _confirm(self, test) -> dict[str, str]:
        """Read the table back: an 'ok' from the router is not proof it saved anything."""
        rows: dict[str, str] = {}
        for wait in (0, 2):
            time.sleep(wait)
            rows = self._run(self._read_reservations)
            if test(rows):
                break
        return rows

    def rename(self, mac: str, name: str) -> None:
        name = name.strip()
        if not name:
            raise ValueError("Enter a name.")
        self._run(lambda d: d.clients.update(mac, name))
        with self._state:
            if colon_mac(mac) in self.clients:
                self.clients[colon_mac(mac)]["name"] = name
            self.version += 1


def silent_note(name: str) -> str:
    return (
        f"{name} does not answer the main Deco, so its devices may be missing from the router's list. "
        "Restarting that Deco may fix it. Devices found by scan are still shown."
    )


def local_network(host: str):
    """The local network that the router is on, or None (for example on a VPN only)."""
    text = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=10).stdout
    for ip, mask in re.findall(r"inet (?:addr:)?([\d.]+).*?(?:netmask |Mask:)(0x[0-9a-f]{8}|[\d.]+)", text):
        if mask.startswith("0x"):
            mask = str(ipaddress.IPv4Address(int(mask, 16)))
        network = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        if ipaddress.IPv4Address(host) in network and network.prefixlen >= 21:
            return network
    return None


def poke(network) -> None:
    """Send one empty packet to each address, so this computer looks up who has it."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for count, address in enumerate(network.hosts()):
            try:
                sock.sendto(b"", (str(address), 9))
            except OSError:
                pass  # nobody there
            if count % 16 == 15:
                time.sleep(0.03)
    time.sleep(2)


def scan_network(host: str) -> dict[str, str] | None:
    """MAC -> IP of everything that answers on the local network."""
    network = local_network(host)
    if network is None:
        return None
    poke(network)
    text = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=20).stdout
    return read_arp(text, network)


def read_arp(text: str, network) -> dict[str, str]:
    found: dict[str, list[str]] = {}
    for ip, raw in re.findall(r"\(([\d.]+)\) at ([0-9a-fA-F:]{11,17}) ", text):
        mac = ":".join(part.zfill(2) for part in raw.split(":")).upper()  # macOS drops zeros
        address = ipaddress.IPv4Address(ip)
        if not MAC.fullmatch(mac) or int(mac[:2], 16) & 1 or address not in network:
            continue  # broadcast and multicast
        found.setdefault(mac, []).append(ip)
    # One MAC on several addresses is something answering for others, not a device.
    return {mac: ips[0] for mac, ips in found.items() if len(ips) == 1}


def objects(reply: dict, key: str) -> list[dict]:
    value = reply.get(key)
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def tidy(exc: Exception) -> str:
    """Error text without the session token that is part of every router URL."""
    text = re.sub(r";stok=[^/\s]*", "", str(exc))
    if "timed out" in text.lower():
        return "the router took too long to answer. (" + text.split(": ")[0] + ")"
    return text


def login_message(exc: DecoError) -> str:
    if isinstance(exc, TransportError) and exc.status_code is None:
        return f"Could not reach the router: {tidy(exc)}"
    return (
        "The router refused the login. Check that this is the password of the TP-Link ID "
        f"that owns the network, and close the Deco app. ({exc})"
    )


MAC = re.compile(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}")


def make_handler(router: Router, port: int):
    token = secrets.token_urlsafe(24)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'",
            )
            self.end_headers()
            self.wfile.write(data)

        def allowed(self, need_token=True):
            """Keep other websites open in the same browser from driving the router."""
            good = self.headers.get("Host") in hosts and (
                not need_token
                or secrets.compare_digest(self.headers.get("X-Deco-Token", ""), token)
            )
            if not good:
                self.reply(403, {"error": "Reload the page."})
            return good

        def answer(self, work):
            try:
                self.reply(200, work() or {"ok": True})
            except ValueError as exc:
                self.reply(400, {"error": str(exc)})
            except DecoError as exc:
                self.reply(502, {"error": tidy(exc)})

        def do_GET(self):
            if self.path == "/":
                if self.allowed(need_token=False):
                    page = PAGE.read_text().replace("__TOKEN__", token)
                    self.reply(200, page.encode(), "text/html")
            elif self.path == "/api/devices":
                if self.allowed():
                    self.answer(router.view)
            else:
                self.reply(404, {"error": "Not found"})

        def do_POST(self):
            if not self.allowed():
                return
            size = int(self.headers.get("Content-Length") or 0)
            if size > 32768:
                return self.reply(413, {"error": "Too large"})
            try:
                body = json.loads(self.rfile.read(size) or b"{}")
                if self.path == "/api/reconnect":
                    return self.answer(router.reconnect)
                if self.path == "/api/refresh":
                    return self.answer(router.refresh)
                if self.path == "/api/reserve":
                    items = [(str(i["mac"]), str(i["ip"]).strip()) for i in body["items"]]
                    if not items or not all(MAC.fullmatch(m) for m, _ in items):
                        raise ValueError
                    return self.answer(lambda: router.reserve(items))
                mac = str(body["mac"])
                if not MAC.fullmatch(mac):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self.reply(400, {"error": "Bad request"})
            actions = {
                "/api/release": lambda: router.release(mac),
                "/api/rename": lambda: router.rename(mac, str(body.get("name", ""))),
            }
            if self.path not in actions:
                return self.reply(404, {"error": "Not found"})
            self.answer(actions[self.path])

    return Handler


def keychain(*args, **kwargs):
    return subprocess.run(["security", *args], text=True, **kwargs)


def get_password(remember: bool) -> str:
    if sys.platform == "darwin":
        item = ("-a", "owner", "-s", KEYCHAIN_SERVICE)
        if remember:
            print("Enter the password of the TP-Link ID that owns the network (asked twice).")
            # A trailing -w makes macOS ask for it, so it never appears in a command line.
            keychain("add-generic-password", "-U", *item, "-w", check=True)
        saved = keychain("find-generic-password", *item, "-w", capture_output=True)
        if saved.returncode == 0:
            return saved.stdout.rstrip("\n")
    elif remember:
        sys.exit("--remember needs the macOS Keychain.")
    return getpass.getpass("Password of the TP-Link ID that owns the network: ")


def use_http() -> None:
    """The library only speaks https; some firmware may only answer http."""
    for name in ("login_url", "admin_url"):
        original = getattr(endpoints, name)
        setattr(endpoints, name, lambda *a, f=original: f(*a).replace("https://", "http://", 1))


def main() -> None:
    parser = argparse.ArgumentParser(description="Local dashboard for a TP-Link Deco mesh")
    parser.add_argument("--list-all", action="store_true", help="print the Decos in the mesh and exit")
    parser.add_argument("--device", action="append", default=[], metavar="NAME",
                        help="load only the devices on this Deco (can be repeated)")
    parser.add_argument("--router", default="192.168.68.1", help="address of the main Deco")
    parser.add_argument("--port", type=int, default=8068)
    parser.add_argument("--timeout", type=float, default=90, help="seconds to wait for each router answer")
    parser.add_argument("--http", action="store_true", help="use http if https to the router fails")
    parser.add_argument("--remember", action="store_true", help="save the password in the Keychain")
    parser.add_argument("--forget", action="store_true", help="delete the saved password")
    parser.add_argument("--probe", action="store_true", help="list what the router answers, read-only")
    parser.add_argument("--version", action="version", version=f"deco-dashboard {VERSION}")
    parser.add_argument("--no-open", action="store_true", help="do not open the browser")
    args = parser.parse_args()

    if args.forget:
        keychain("delete-generic-password", "-a", "owner", "-s", KEYCHAIN_SERVICE, capture_output=True)
        return print("Saved password removed.")
    if args.http:
        use_http()

    router = Router(args.router, "admin", get_password(args.remember), args.timeout)
    try:
        router.login()
    except DecoError as exc:
        sys.exit(str(exc) + ("" if args.http else "\nIf the router was unreachable, try again with --http."))

    if args.probe:
        for c in router._run(lambda d: d.capabilities.probe()):
            print(f"{c.status:7} {c.path}?form={c.form}  {c.detail}")
        return None

    if args.list_all or args.device:
        try:
            nodes = router._run(router._read_nodes)
        except DecoError as exc:
            sys.exit(tidy(exc))
        listing = "\n".join(
            f"  {n['name']:20} {n['ip']:16} {'main' if n['main'] else ''}{'' if n['online'] else 'offline'}".rstrip()
            for n in nodes
        )
        if args.list_all:
            return print(listing)
        for wanted in args.device:
            found = [n["mac"] for n in nodes if n["name"].casefold() == wanted.strip().casefold()]
            if not found:
                sys.exit(f"No Deco is called {wanted!r}. These are in the mesh:\n{listing}")
            router.only += found

    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(router, args.port))
    url = f"http://127.0.0.1:{args.port}/"
    router.start()
    print(f"Dashboard: {url}  (Ctrl+C to stop)")
    if not args.no_open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()


if __name__ == "__main__":
    main()
