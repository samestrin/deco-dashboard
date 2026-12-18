# deco-dashboard

> **Manage the devices on a TP-Link Deco mesh from your Mac, in one page, without the phone app.**
> *One Python script and one HTML page. Runs on your Mac, talks straight to the router, no cloud.*

[![Python Version](https://img.shields.io/badge/python-3.14%2B-blue)](https://www.python.org/)
[![Test](https://github.com/samestrin/deco-dashboard/actions/workflows/test.yml/badge.svg)](https://github.com/samestrin/deco-dashboard/actions/workflows/test.yml)
[![License](https://img.shields.io/github/license/samestrin/deco-dashboard)](LICENSE)

`deco-dashboard` shows every device on the mesh in one list, with its address, its MAC and the Deco it is connected to, and lets you reserve addresses from that list. Deco routers are managed from a phone app, which makes a job like reserving ten addresses slow. This does it from a desk.

- **`deco.py`**: the tool. It signs in to the router, scans the local network and serves the page on your Mac only.
- **`index.html`**: the page.

![The dashboard, with sample devices](docs/images/dashboard.png)

## Install

```bash
brew install uv
git clone https://github.com/samestrin/deco-dashboard.git
cd deco-dashboard
uv run deco.py
```

Requires macOS and [uv](https://docs.astral.sh/uv/), which downloads Python 3.14 and the one library it needs on the first run. Linux should work if `ifconfig` and `arp` are installed, but I have not tried it.

It asks for the password of the TP-Link ID that owns the network (the account you use in the Deco app, not the Wi-Fi password), then opens http://127.0.0.1:8068.

## Usage

```bash
uv run deco.py                          # every device on the mesh
uv run deco.py --list-all               # print the Decos and their names, then exit
uv run deco.py --device "Guest Room"    # only the devices on one Deco (repeat for more)
uv run deco.py --remember               # save the password in the macOS Keychain
uv run deco.py --forget                 # delete the saved password
uv run deco.py --router 192.168.68.1    # address of the main Deco, if it is not the default
```

In the page you can search, sort, filter by Deco, rename a device, and reserve, edit or release its address. To reserve many at once, tick the devices and press **Reserve current addresses**. A device that connects while the page is open is marked "Just joined".

| Flag | Default | What it does |
|---|---|---|
| `--port` | `8068` | Port for the page |
| `--timeout` | `90` | Seconds to wait for each answer from the router |
| `--http` | off | Use http if https to the router fails |
| `--probe` | off | List what this router's API answers (reads only), then exit |
| `--no-open` | off | Do not open the browser |

## How it works

**Two sources, because the router's own list is not enough.** The Deco's list has names and connection types, but it is slow and it leaves devices out. So your Mac also scans the local network every 30 seconds, which finds a new device quickly and finds devices the Deco does not mention. A reservation needs only an address and a MAC, so those devices can be reserved too.

**The page never waits for the router.** On my mesh (five Deco XE75 Pro units, about 60 devices) the full list took 19 to 60 seconds to arrive, measured 2026-12-18. The page shows what is known and fills in the rest, and a change you make goes ahead of background reads.

**It goes easy on the router.** The full list is read every 5 minutes while the page is open, and each Deco is asked for its own list at the start and then every 2 hours.

## Limits and safety

**This uses an unofficial API.** TP-Link does not document it, so a firmware update can break this tool. It is not affiliated with or endorsed by TP-Link.

**It is confirmed on one model, the Deco XE75 Pro.** I have used it on my own mesh to find devices, reserve addresses and rename devices. Editing or releasing a reservation is tested only against a simulated router so far. Other Deco models may work, but I have not tried them, so make one reservation and check it in the Deco app before you do many.

**A reservation counts as saved only after it is read back from the router.** If the router says "ok" but did not save it, the page says so.

**The page answers only to your own computer.** It listens on 127.0.0.1 and refuses requests from other websites open in the same browser. There is no option to share it on the network, because it has no login of its own.

**The password stays on your Mac.** It is asked for each time, or kept in the macOS Keychain with `--remember`. It is encrypted before it goes to the router. The router's https certificate is self-signed and is not verified, so use this only on a network you trust.

**A wrong password is tried once.** It is not repeated until you press Reconnect, so it cannot lock the account.

**The router may allow one sign-in at a time.** If the Deco app signs this tool out, it signs back in at the next read.

**A private MAC breaks a reservation.** Phones and tablets often change their MAC. Those devices are marked; turn the setting off for your network on the device first.

**"(likely)" is a guess.** It means one Deco did not answer, and the device was on none of the others.

**The scan does not see everything.** Sleeping devices and devices on the guest network may not answer, and a network larger than /21 is not scanned.

It does not do port forwarding, parental controls, Wi-Fi settings or firmware updates. Use the Deco app for those. Where this is going is in [VISION.md](VISION.md).

## Development

```bash
uv run pytest          # the test suite, against a simulated router (no Deco needed)
uv run ruff check .    # lint
```

CI runs both on macOS and Linux. The simulated router in `tests/fake_router.py` speaks the real encrypted protocol and has the bad habits seen on a real one: slow answers, short lists, Decos that never reply, and changes that are accepted but not saved.

The router protocol comes from [tplink-deco-api](https://github.com/roquerodrigo/tplink-deco-api) (MIT), pinned to one commit.

## License

MIT, see [LICENSE](LICENSE).
