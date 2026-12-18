# Working on deco-dashboard

House rules for an agent making changes to this repository. Read [VISION.md](VISION.md) first.

One rule sits above the rest: **nothing may report success when it did not succeed.** The router says "ok" to changes it does not save, sends short lists, and ends sessions with a text error code. Read a change back before calling it saved.

## Commands

```bash
uv run pytest          # the suite, against tests/fake_router.py
uv run ruff check .    # lint
```

## Rules

- Never run a change against a real router. The simulated one is enough; add a new bad habit there when a real router shows one.
- Do not poll the router more often without a measurement that shows it can take it.
- Keep the page on 127.0.0.1, and keep the token and Host checks on every request.
- Never print or log the password or the session token (`stok`). Use `tidy()` for error text.
- Device names come from the network and are untrusted. In the page, set them with `textContent`, never as HTML.
- The library is pinned in two places, `deco.py` and `pyproject.toml`. Change both; a test checks it.
- Put no real device names, MACs or home addresses in tests, docs or screenshots.
