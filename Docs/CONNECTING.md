# Connecting Two MDP Peers (Zero-Server Guide)

This guide shows how to build `mdp-demo` and connect two MDP endpoints across home routers, Double-NAT chains, IPv6, or local networks — with no central server, no public DHT, and no manual router port forwarding.

It is self-contained: a person or automation agent can follow it end-to-end without reading the source code.

---

## 1. Build `mdp-demo`

From the repository root, build the release binary:

```sh
cd ref/mdp
cargo build --release --bin mdp-demo
```

The binary is created at:

- **Windows:** `ref\mdp\target\release\mdp-demo.exe`
- **Linux / macOS:** `ref/mdp/target/release/mdp-demo`

No extra runtime services or external dependencies are required.

---

## 2. Find a Local Bind Address

`mdp-demo` refuses wildcard bind addresses (`0.0.0.0` or `::`) because spec 06 (UDP rule 4) requires replies to leave from the exact source address a packet arrived on. Pass your machine's active LAN IPv4 address (and optionally a global IPv6 address) with `--bind` / `--bind6`.

- **Windows (PowerShell):**
  ```powershell
  Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object InterfaceAlias, IPAddress
  ```
- **macOS:**
  ```sh
  ipconfig getifaddr en0
  ```
- **Linux:**
  ```sh
  ip -4 route get 192.0.2.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}'
  ```

Optional global IPv6 check (addresses starting with `2` or `3`; ignore `fe80::` link-local and `fc00::`/`fd00::` unique-local):

- **Windows (PowerShell):** `Get-NetIPAddress -AddressFamily IPv6 | Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notlike 'fe80:*' }`
- **Linux / macOS:** `ip -6 addr show scope global` or `ifconfig | grep inet6`

---

## 3. Quick Start: Pair and Connect Over the Internet

### Keep state outside the repository

Choose a state directory outside the git working tree (for example `~/mdp-state` on Linux/macOS or `%LOCALAPPDATA%\mdp-state` on Windows). It holds the pair secrets, remembered bind address, and remembered port.

### Step A: Pair both peers

Run `pair` on both machines at the same time (or one after the other). Use `--auto-nat` so each side attempts automatic router mapping (including 2-hop Double-NAT), auto-detects global IPv6 if available, and advertises its reachable address in the pairing payload.

**Peer A:**
```sh
./ref/mdp/target/release/mdp-demo pair /path/to/state-a --bind <peer-a-lan-ip> --auto-nat
```

**Peer B:**
```sh
./ref/mdp/target/release/mdp-demo pair /path/to/state-b --bind <peer-b-lan-ip> --auto-nat
```

Each endpoint prints:
1. A line like `portmap: <ext-ip>:<port> via PCP (2 hop(s), public=true)` if automatic port mapping succeeded (note whether `public=true` or `public=false`).
2. Its pairing payload as unpadded base64url text after `payload: `.

**Exchange payloads out-of-band** over a channel only the two parties control (spec 01: never send pairing payloads over a shared/untrusted network channel). Paste the peer's exact payload text with **no extra spaces, tabs, line breaks, or `=` padding**, and press Enter.

Both endpoints store the pair and print `paired: this is peer 1 here (Lo side)` or `(Hi side)`.

> **Tip (scripts & automation):** Pass `--events json` to emit structured JSON lines (`{"t":...,"ev":"..."}`) on stdout. For offline/local file-based pairing, `--payload-out <file>` and `--payload-in <file>` read/write raw payload bytes on local non-network storage.

### Step B: Run and verify the connection

Start `run` on both machines with the same `--bind` and `--auto-nat` flags:

**Peer A:**
```sh
./ref/mdp/target/release/mdp-demo run /path/to/state-a --bind <peer-a-lan-ip> --auto-nat
```

**Peer B:**
```sh
./ref/mdp/target/release/mdp-demo run /path/to/state-b --bind <peer-b-lan-ip> --auto-nat
```

Typing any plain line sends it as a sealed datagram to the selected peer (default `peer 1`). A line that starts with `/` is a command, and one the demo does not know is refused, not sent. Type `/status` to inspect session state, and `/quit` to cleanly close and unmap any router port mappings.

**Expected healthy events:**
- `bound` — local UDP socket bound (same port remembered from `pair` unless `--no-keep-port` was passed).
- `portmap` — router mapping active (`proto`, `hops`, `public=true|false`). Note: `pair` unmaps its temporary lease on exit, and `run` requests a fresh lease for the same port.
- `validated` — peer's reachability verified end-to-end.
- `session` — encrypted session established.
- `delivered` — sealed message received (`via=udp from=<ip:port>`).

---

## 4. What `--auto-nat` Enables (Zero-Server Connectivity Layers)

`--auto-nat` is shorthand for `--portmap --knock --lan` plus automatic global IPv6 discovery when no `--bind6` is given. Each layer is strictly zero-server and keeps v1 defaults unchanged when omitted:

1. **Automatic port mapping (`--portmap`, `--gateway <ip>`):**
   Tries **PCP v2** (IPv4 & IPv6), falls back to **NAT-PMP v0**, then **UPnP IGD v1/v2** (SSDP with local-only SSRF guard and 64 KiB cap; UPnP description is `"udp"`). If Hop 1 reports an RFC 1918 private external IP (Double-NAT), automatically cascades a second hop to the outer gateway (e.g. inner mesh router -> outer ISP gateway) using Hop 1's external IP as Hop 2's PCP `client_ip`. Leases renew automatically and are unmapped on `/quit`.
2. **Dual-stack IPv6 (`--bind6 <ipv6>`):**
   Runs IPv4 and IPv6 UDP bearers side by side in `UdpPool`, prioritizing hints `advertised -> IPv6 -> IPv4`. If both peers have global IPv6 (with firewall pinhole/PCP), they connect directly with no IPv4 NAT involved.
3. **Surgical direct knocking & NAT keepalive (`--knock`):**
   Uses a bounded 3-phase schedule (20 packets max over 15 minutes: burst at `0s, 1.5s, 4s`, steady every `15s` through `180s`, backoff to `900s`). Reuses a single already-sealed `Message1` (zero extra sealed counters), stops immediately on validation, fires an instant reverse-punch on the `Lo` side, and sends one 139-byte bare session acknowledgement every `20s` when idle to keep port-restricted NAT mappings warm.
4. **Silent pair-derived LAN discovery (`--lan`):**
   Discovers paired peers on the same local subnet with zero fixed ports and zero cleartext metadata. Each pair derives a private RFC 2365 multicast group (`239.192.0.1..=239.254.255.255`, avoiding SSDP) and mirrored ports (`49152..=65535`). Probes run every 5 seconds.
5. **Mutual-peer holders (`--hold`):**
   Optional mutual-peer rendezvous, relay, and offline holding (spec 05), served by an endpoint both peers are paired with.

---

## 5. Reference: CLI Flags & Runtime Commands

### `pair` and `run` flags

| Flag | Commands | Purpose |
| --- | --- | --- |
| `--bind <ip>` | `pair`, `run` | Local IPv4/IPv6 address to bind (remembered in state dir; wildcard refused). |
| `--bind6 <ipv6>` | `pair`, `run` | Optional second IPv6 socket for dual-stack operation. |
| `--port <n>` | `pair`, `run` | Specific UDP port to bind (default: remembered port or OS-assigned). |
| `--no-keep-port` | `pair`, `run` | Do not persist the chosen port across restarts. |
| `--no-last-address` | `run` | Do not load or persist the peer's last validated address. |
| `--auto-nat` | `pair`, `run` | Enable `--portmap`, `--knock`, `--lan`, and auto global IPv6 discovery. |
| `--portmap` | `pair`, `run` | Request automatic PCP / NAT-PMP / UPnP port mapping (with Double-NAT cascade). |
| `--gateway <ip>` | `pair`, `run` | Override auto-detected Hop 1 gateway IP for `--portmap`. |
| `--advertise <ip[:port]>` | `pair`, `run` | Advertise a known public/forwarded address in pairing hints and capabilities. |
| `--knock` | `run` | Enable surgical direct knocking (20 packets / 15 min) and 20 s idle keepalive. |
| `--lan` | `run` | Enable pair-derived RFC 2365 multicast LAN discovery. |
| `--hold` | `pair`, `run` | Act as a mutual-peer holder (rendezvous, relay, offline store-and-forward). |
| `--events json\|text` | `pair`, `run` | Event output format (default: `text`). |
| `--payload-out <file>` | `pair` | Write raw pairing payload bytes to a local non-network file. |
| `--payload-in <file>` | `pair` | Read raw pairing payload bytes from a local non-network file. |

### Interactive commands (during `run`)

| Command | Effect |
| --- | --- |
| `/status` | Print per-peer session state, candidates, counters, portmap, and LAN listeners (ends with `end status`). |
| `/to <peer>` | Select the peer ID that plain typed lines are sent to. |
| `/check` | Run the local-address change check immediately. |
| `/portmap` | Run or refresh automatic router port mapping now. |
| `/bind6 <ipv6>` | Bind an additional IPv6 socket at runtime. |
| `/candidate <ip:port> [<peer>]` | Add a direct candidate address for a peer. |
| `/knock [<peer>] [<ip:port>]` | Start surgical direct knocking (optionally adding and targeting `<ip:port>`). |
| `/lan` | Start LAN discovery (if off) and send an immediate probe. |
| `/holder <holder> [<peer>]` | Register `<peer>` (default: selected) with mutual holder `<holder>`. |
| `/quit` | Cleanly unmap router leases and exit. |

---

## 6. Connection Troubleshooting Matrix

| Network situation | Recommended path |
| --- | --- |
| **At least one peer reports `public=true` from `--portmap`** (even behind Double-NAT) | **Direct, no third peer needed.** Make sure the peer with `public=true` ran `pair` with `--auto-nat` (or `--portmap`), or share its `<ext-ip>:<port>` and run `/candidate <ext-ip>:<port>` + `/knock` on the other side. |
| **Both peers have global IPv6** | **Direct over IPv6, no third peer needed.** Use `--auto-nat` or `--bind6 <global-ipv6>` on both sides; ensure OS/router firewall allows inbound UDP on the bound port. |
| **Both peers on the same LAN** | **Direct over LAN multicast.** Use `--lan` (included in `--auto-nat`). Peers discover each other within ~5 seconds even if prior port hints changed. |
| **Neither has `public=true` or global IPv6, both behind port-preserving NATs** | **Direct knocking.** Exchange current public `IP:port` out-of-band, run `/candidate <peer-ip:port>` on both sides, then `/knock`. Keep both processes running (the 20-packet schedule covers staggered starts up to 15 minutes). |
| **Both behind symmetric NAT or CGNAT (no UPnP/PCP/IPv6)** | **Mutual-peer holder fallback.** Run a third endpoint with `--hold` on any reachable host (a peer that gets `public=true` or a small VPS with `--advertise <ip:port>`), pair both peers with it using `--hold` during `pair`, and run `/holder <holder-peer-id>` on each peer. Both peers must register with the same holder. |

### Common checks

- **OS firewall:** On Windows, allow inbound/outbound UDP for `mdp-demo.exe` (Windows Defender Firewall often prompts once on Private networks). On Linux (`ufw`/`nftables`) or macOS, ensure UDP is not blocked for the chosen port.
- **Port mismatch after restart:** If you paired with `--no-keep-port`, the port changes on `run`. Either omit `--no-keep-port` so the port is remembered, or share the new mapped `IP:port` and use `/candidate` + `/knock`.
- **Router mapping rejected (`portmap_failed`):** Some ISP gateways disable UPnP/PCP/NAT-PMP or sit behind carrier-grade NAT (CGNAT, `100.64.0.0/10`, which reports `public=false`). Pass `--gateway <router-ip>` if auto-detection picks the wrong interface, or fall back to direct knocking / a mutual `--hold` peer.
- **Pair payload rejected:** Ensure the pasted text is exact unpadded base64url with no leading/trailing spaces or quotes; the ceremony stays open so you can paste again.
