# Changelog

All notable changes to deco-dashboard are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.1.0] - 2026-12-18

### Added

- One page with every device on the mesh: name, address, MAC, connection and Deco, with search, sort and filters.
- Reserve, edit and release addresses, one at a time or many at once. Each change is read back from the router.
- A scan of the local network every 30 seconds, which finds devices the router's own list leaves out.
- "Just joined" for devices that connect while the page is open, and a warning for private MACs.
- `--list-all`, `--device`, `--remember`, `--forget`, `--probe`, `--timeout` and `--http`.

### Security

- The page listens on 127.0.0.1 only and refuses requests from other websites.
- The password is kept in the macOS Keychain or not at all.
