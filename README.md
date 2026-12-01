# IP Info Tool

A lightweight Rust CLI tool to fetch IP address information using [ip-api.com](http://ip-api.com), with pretty-printed and colorized JSON output and zero external dependencies.

---

## Features

- Fetch information about your own IP or any target IP/domain.
- `--check` (`-c`) privacy & identity self-audit:
  - Public IP, geolocation, ISP/ASN, reverse DNS, and VPN/proxy/Tor/hosting detection.
  - IPv4 vs IPv6 exit reachability check.
  - DNS & EDNS Client Subnet (ECS) leak probe via `edns.ip-api.com`, plus local `/etc/resolv.conf` inspection.
  - Local outbound IPv4/IPv6 routing, network/tunnel interfaces, local IPv6 addresses, and proxy environment variables.
  - Timezone & locale fingerprint comparison against your public IP location.
  - OS, kernel, hostname, uptime, CPU, RAM, and user/session/SSH identity summary.
- Displays clean, colorized output (with automatic plain output when piped, `--no-color`, or `--json` for `--check`).
- Pure Rust standard library implementation with no external crates or runtime dependencies.

---

## Requirements

- Rust toolchain (`rustc` and `cargo`)

---

## Build & Install

```bash
# Build release binary
make build

# Run tests
make test

# Install to ~/.local/bin/trace (override with PREFIX=... BIN_NAME=...)
make install

# Uninstall
make uninstall
```

You can also use Cargo or `./install.sh` directly:

```bash
cargo build --release
cargo run -- [IP_ADDRESS]
./install.sh
```

---

## Usage

```bash
ip-info [OPTIONS] [IP_ADDRESS]
```

* `[IP_ADDRESS]` is optional.
  * If provided, the tool fetches information for that IP or domain.
  * If omitted, it fetches information about your own IP.
* `-c`, `--check` runs a full self-trace audit (public IP, DNS/EDNS leak check, local interfaces/tunnels, timezone/locale fingerprint, and OS/user identity).
* `--json` outputs the `--check` audit as structured JSON.
* `--no-color` disables ANSI color output.

**Examples:**

```bash
# Get information about your own IP
./target/release/ip-info

# Get information about a target IP
./target/release/ip-info 8.8.8.8

# Run full IP, DNS leak, network, and OS identity check
./target/release/ip-info --check

# Run full check as JSON
./target/release/ip-info --check --json
```

---

## Output

The tool returns a JSON object with details such as:

* `status` – success or fail
* `country`
* `regionName`
* `city`
* `zip`
* `lat` / `lon` – latitude and longitude
* `isp` – Internet Service Provider
* `query` – the IP address queried

Example:

```json
{
  "status": "success",
  "country": "United States",
  "regionName": "California",
  "city": "Mountain View",
  "zip": "94035",
  "lat": 37.386,
  "lon": -122.0838,
  "isp": "Google LLC",
  "query": "8.8.8.8"
}
```

---

## License

This project is licensed under the MIT License.
