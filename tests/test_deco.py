"""Each test names the behavior it defends. Nothing here needs a real router."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import threading
import time
import tomllib
from http.server import ThreadingHTTPServer
from pathlib import Path

import deco
import pytest
from fake_router import NODES, PASSWORD, FakeRouter

ROOT = Path(deco.__file__).parent
PRINTER, OFFLINE, SERVER = "3C:11:22:33:44:04", "3C:11:22:33:44:08", "3C:11:22:33:44:02"
HIDDEN_TV = "5C:BA:07:01:02:03"
OFFICE = "AA:00:00:00:00:02"

deco.use_http()


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(deco, "scan_network", lambda host: {})
    real_sleep = time.sleep
    monkeypatch.setattr(deco.time, "sleep", lambda s: real_sleep(min(s, 0.01)) if s >= 2 else real_sleep(s))


@pytest.fixture
def fake():
    router = FakeRouter()
    yield router
    router.close()


@pytest.fixture
def router(fake):
    return deco.Router(fake.address, "admin", PASSWORD, timeout=0.7)


def device(router, mac):
    return next((d for d in router.view()["devices"] if d["mac"] == mac), None)


def online(router):
    return sum(d["online"] for d in router.view()["devices"])


# --- reading ---


def test_reads_decos_devices_locations_and_reservations(router):
    router._read_all(True)
    view = router.view()
    assert [n["name"] for n in view["nodes"]] == ["Living room", "Office", "Garage"]
    assert (len(view["devices"]), online(router), view["limit"]) == (12, 11, 64)
    assert device(router, PRINTER)["node"] == OFFICE
    assert device(router, SERVER)["reserved"] == "192.168.68.56"
    assert view["warnings"] == []


def test_odd_name_does_not_hide_the_list(router, fake):
    fake.clients[0]["name"] = "not base64!"
    router._read_all(True)
    assert device(router, "3C:11:22:33:44:00")["name"] == "not base64!"


def test_expired_session_logs_in_again(router, fake):
    router._read_all(True)
    fake.expire = True
    router._read_all(True)
    assert fake.logins == 2 and online(router) == 11


def test_wrong_password_is_tried_once(fake):
    """Repeating it in the background could lock the owner's account."""
    router = deco.Router(fake.address, "admin", "wrong", timeout=1)
    for _ in range(3):
        with pytest.raises(deco.RouterRefused, match="refused the login"):
            router._read_all(True)
    assert fake.logins == 1


def test_short_list_does_not_replace_a_good_one(router, fake):
    """A real XE75 Pro returned 7 devices out of about 60."""
    router._read_all(True)
    fake.cut = 2
    router._read_all(False)
    assert online(router) == 11


def test_device_that_blinks_out_is_kept_and_not_called_new(router, fake):
    router._read_all(True)
    printer = fake.clients.pop(4)
    router._read_all(False)
    assert device(router, PRINTER)["online"]
    fake.clients.append(printer)
    router._read_all(False)
    assert not device(router, PRINTER)["joined"]


def test_device_gone_past_the_grace_period_is_offline(router, fake, monkeypatch):
    router._read_all(True)
    fake.clients.pop(4)
    monkeypatch.setattr(deco, "GRACE_SECONDS", 0)
    router._read_all(False)
    assert not device(router, PRINTER)["online"]


def test_device_that_comes_online_is_marked(router, fake):
    router._read_all(True)
    fake.clients[8]["online"] = True
    router._read_all(False)
    assert device(router, OFFLINE)["joined"]


def test_one_silent_deco_is_a_warning_and_its_devices_are_a_guess(router, fake):
    fake.silent = {"AA-00-00-00-00-02"}
    router._read_all(True)
    assert "Office does not answer" in router.view()["warnings"][0]
    assert device(router, PRINTER)["node"] == OFFICE and device(router, PRINTER)["likely"]
    assert not device(router, SERVER)["likely"]


def test_full_list_silent_falls_back_to_each_deco(router, fake):
    fake.silent = {"default"}
    router._read_all(True)
    assert online(router) == 11 and "full list" in router.view()["warnings"][0]


def test_nothing_answers_is_an_error_not_an_empty_list(router, fake):
    fake.silent = {"default", *(n[0] for n in NODES)}
    with pytest.raises(deco.RouterRefused, match="did not return any device list"):
        router._read_all(True)


def test_only_one_deco(router, fake):
    router.only = [OFFICE]
    router._read_all(True)
    assert {d["node"] for d in router.view()["devices"]} == {OFFICE}
    assert len(router.view()["nodes"]) == 1


# --- the network scan ---


ARP = """\
? (192.168.68.1) at aa:0:0:0:0:1 on en0 ifscope [ethernet]
? (192.168.68.142) at 5c:ba:7:1:2:3 on en0 ifscope [ethernet]
? (192.168.68.150) at (incomplete) on en0 ifscope [ethernet]
? (192.168.68.160) at 70:1:2:3:4:5 on en0 ifscope [ethernet]
? (192.168.68.161) at 70:1:2:3:4:5 on en0 ifscope [ethernet]
? (192.168.71.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (10.0.0.5) at 8:1:2:3:4:5 on en1 ifscope [ethernet]
"""


def test_arp_table_keeps_only_real_neighbors():
    network = ipaddress.IPv4Network("192.168.68.0/22")
    assert deco.read_arp(ARP, network) == {
        "AA:00:00:00:00:01": "192.168.68.1", HIDDEN_TV: "192.168.68.142",
    }


@pytest.mark.parametrize(("line", "expected"), [
    ("inet 192.168.68.50 netmask 0xfffffc00 broadcast 192.168.71.255", "192.168.68.0/22"),
    ("inet 192.168.68.50  netmask 255.255.255.0  broadcast 192.168.68.255", "192.168.68.0/24"),
    ("inet 10.8.0.2 netmask 0xffffff00", None),  # on a VPN only: scan nothing
    ("inet 192.168.0.5 netmask 0xffff0000", None),  # too large to scan politely
])
def test_scan_stays_on_the_routers_network(monkeypatch, line, expected):
    monkeypatch.setattr(deco.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": line})())
    network = deco.local_network("192.168.68.1")
    assert (str(network) if network else None) == expected


def test_scan_finds_and_reserves_a_device_the_router_omits(router, fake, monkeypatch):
    router._read_all(True)
    monkeypatch.setattr(deco, "scan_network", lambda host: {HIDDEN_TV: "192.168.68.142"})
    monkeypatch.setattr(router, "_look_up", lambda *a: None)
    router._scan()
    found = device(router, HIDDEN_TV)
    assert found["online"] and not found["listed"]
    assert router.reserve([(HIDDEN_TV, "192.168.68.142")]) == {"failed": {}}
    assert {"mac": "5C-BA-07-01-02-03", "ip": "192.168.68.142"} in fake.reservations


# --- changes ---


def test_reserve_edit_and_release(router, fake):
    router._read_all(True)
    for ip in ("192.168.68.62", "192.168.68.99"):
        assert router.reserve([(PRINTER, ip)]) == {"failed": {}}
        assert device(router, PRINTER)["reserved"] == ip
    router.release(PRINTER)
    assert device(router, PRINTER)["reserved"] == "" and len(fake.reservations) == 1


@pytest.mark.parametrize(("ip", "reason"), [
    ("abc", "Enter an address"),
    ("192.168.68.2", "A Deco uses"),
    ("192.168.68.56", "already reserved"),
])
def test_bad_addresses_never_reach_the_router(router, fake, ip, reason):
    router._read_all(True)
    assert reason in router.reserve([(PRINTER, ip)])["failed"][PRINTER]
    assert fake.adds == 0


def test_router_that_says_ok_but_saves_nothing_is_a_failure(router, fake):
    router._read_all(True)
    fake.forget_writes = True
    assert "did not save" in router.reserve([(PRINTER, "192.168.68.62")])["failed"][PRINTER]
    with pytest.raises(deco.RouterRefused, match="did not save"):
        router.release(SERVER)


def test_one_refused_address_does_not_sink_the_batch(router, fake):
    router._read_all(True)
    fake.refused_ip = "192.168.68.65"
    rows = [(PRINTER, "192.168.68.62"), ("3C:11:22:33:44:05", "192.168.68.65")]
    assert router.reserve(rows)["failed"] == {"3C:11:22:33:44:05": "That address is already in use."}
    assert device(router, PRINTER)["reserved"] == "192.168.68.62"


def test_rename(router):
    router._read_all(True)
    router.rename(PRINTER, " Café printer ")
    assert device(router, PRINTER)["name"] == "Café printer"
    router._read_all(False)
    assert device(router, PRINTER)["name"] == "Café printer"


# --- the local page ---


@pytest.fixture
def page(router):
    router._read_all(True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), object)
    port = server.server_port
    server.RequestHandlerClass = deco.make_handler(router, port)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def call(method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request(method, path, body, headers)
        reply = connection.getresponse()
        return reply.status, reply.read().decode()

    yield call
    server.shutdown()
    server.server_close()


def test_other_websites_cannot_drive_the_router(page):
    token = re.search(r'TOKEN="([^"]+)"', page("GET", "/")[1])[1]
    body = json.dumps({"items": [{"mac": PRINTER, "ip": "192.168.68.62"}]})
    assert page("POST", "/api/reserve", body)[0] == 403
    assert page("GET", "/api/devices")[0] == 403
    assert page("GET", "/", Host="evil.example")[0] == 403
    assert page("POST", "/api/reserve", body, **{"X-Deco-Token": token}) == (200, '{"failed": {}}')


def test_errors_never_show_the_session_token():
    text = deco.tidy(Exception("Failed to POST https://192.168.68.1/cgi-bin/luci/;stok=abc123/admin: 502"))
    assert "abc123" not in text


# --- the repository ---


def test_versions_and_dependency_pins_agree():
    script = re.search(r"tplink-deco-api @ git\+\S+?@(\w{40})", (ROOT / "deco.py").read_text())[1]
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["version"] == deco.VERSION
    assert script in project["dependencies"][0]
    assert f"## [v{deco.VERSION}]" in (ROOT / "CHANGELOG.md").read_text()
