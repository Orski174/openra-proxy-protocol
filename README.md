# openra-proxy-protocol

Real client IP addresses for an OpenRA dedicated server that sits behind a
PROXY-protocol proxy (HAProxy, nginx `stream` + `proxy_protocol`, Traefik
`serversTransport`, …).

OpenRA's engine reads the client address from the accepted socket and cannot
parse a PROXY header: the header bytes decode as a nonsense order frame and
the engine closes the connection. This project adds the missing pieces as an
add-on, without touching the engine:

- **`ProxyProtocol`** — a standalone PROXY v1/v2 header reader, a CIDR trust
  set and the TCP **front door**. No OpenRA dependency, plain base-class
  library code.
- **`OpenRA.Mods.RealIP.dll`** — a server trait, `RealIPFrontDoor`, built
  against a pinned OpenRA release's own `OpenRA.Game.dll` and
  `OpenRA.Mods.Common.dll`. It starts the front door on the server's public
  port and writes each player's real address into the lobby client record in
  `ClientJoined`, which the engine runs before the lobby first syncs.

The server keeps its official upstream installation (AppImage, pin and all);
the mod rides along as a **server-only overlay mod**.

## What it does, and what it doesn't

Does:

- Terminates PROXY v1 and v2 headers on the public port, from trusted
  peers only, and forwards the connection to the engine on an internal port.
- Maps each forwarded connection to the real client address before any byte
  moves, so the lobby record is stamped before the lobby first syncs. The
  mapping is keyed on the upstream connection's full local endpoint and
  exists only while that connection lives, so a connection that did not
  come through the front door can never claim another player's address.
- Sets `Session.Client.IPAddress` (the full address the engine's ban and
  temp-ban lists match), `AnonymizedIPAddress` when the server shares
  anonymised IPs, and `Location` when GeoIP is enabled.
- Applies the engine's ban and temp-ban lists to the real address under the
  engine's lobby lock, before the engine sees the connection - and again at
  join time, so a ban added in between still catches the client.
- Fails closed: a trusted peer whose header is malformed, truncated,
  oversized, unsupported or slow is disconnected; a header that carries no
  usable client address (v2 LOCAL health checks, v1 UNKNOWN, v2 UNSPEC) is
  closed without forwarding, so a fallback address never reaches a lobby
  record or a ban list; an untrusted peer is never parsed and keeps its own
  address; a client whose mapping is missing (a bug, or a connection that
  bypassed the front door) is kicked on the next tick.
- Bounds its resources: caps on concurrent connections (global, and per
  client address - for a trusted peer the address its header names, for an
  untrusted peer its own, with IPv6 keyed per configurable prefix so one
  /64 cannot hold every slot), a connect timeout, an overall header
  deadline, idle and optional total timeouts on every relay - on both the
  receive and the send path, enforced independently (disabling the idle
  timeout does not disable the total deadline). Anything over a cap is
  refused gracefully; a resource-limit failure closes one connection,
  never the server process.
- Logs every decision as `realip:` lines in the server log.

Doesn't:

- It does not modify the engine or its protocol; stock clients notice
  nothing (the mod id and version stay the release's own).
- It does not decode UDP. OpenRA's own traffic is TCP; nothing else.
- It does not manage GeoIP databases; the engine ships one and enables it
  by its own `Server.EnableGeoIP` setting.
- It does not replace a reverse proxy's rate limits; keep those where they
  are (they are the first line of defence and they see the real IPs).

## Installation: the overlay mod

These steps belong in the server's installer image. They assume a
size- and SHA-256-verified, extracted OpenRA release in `squashfs-root/`
(for an AppImage: `./OpenRA-*.AppImage --appimage-extract`, which needs no
FUSE).

1. Put the release asset `OpenRA.Mods.RealIP.dll` next to the engine's own
   DLLs, e.g. into `squashfs-root/usr/lib/openra/`, after checking its
   SHA-256 against the release's `SHA256SUMS`.
2. Copy the release's `ra` mod directory as an overlay mod whose *directory
   name* is the mod id:

   ```sh
   cp -a squashfs-root/usr/lib/openra/mods/ra /path/to/overlay/ra
   ```

3. Make two edits to `/path/to/overlay/ra/mod.yaml` — nothing else:

   ```sh
   # 1. append the DLL to the mod's Assemblies
   sed -i 's/^Assemblies: OpenRA.Mods.Common.dll, OpenRA.Mods.Cnc.dll$/Assemblies: OpenRA.Mods.Common.dll, OpenRA.Mods.Cnc.dll, OpenRA.Mods.RealIP.dll/' /path/to/overlay/ra/mod.yaml
   # 2. add the trait as the first ServerTraits entry
   sed -i '0,/^ServerTraits:/s/^ServerTraits:/ServerTraits:\n\tRealIPFrontDoor/' /path/to/overlay/ra/mod.yaml
   ```

4. Check both edits landed, or stop the install:

   ```sh
   grep -q 'OpenRA.Mods.Common.dll, OpenRA.Mods.Cnc.dll, OpenRA.Mods.RealIP.dll' /path/to/overlay/ra/mod.yaml \
     && grep -q $'^\tRealIPFrontDoor$' /path/to/overlay/ra/mod.yaml \
     || exit 1
   ```

5. Start the server with the overlay mod and the internal port:

   ```sh
   squashfs-root/AppRun --server \
     Game.Mod=/path/to/overlay/ra \
     Server.ListenPort=11234 \
     Server.Name="…" Server.Password="…" …   # the rest unchanged
   ```

   `Game.Mod` given as a path loads that directory as the mod with the mod
   id taken from the directory name (`ra`), so the engine still reports
   `Starting dedicated server for mod: ra` and stock clients match the
   release's version exactly. The engine now listens on the internal port;
   the front door owns the public one.

The mod directory name must stay `ra` (or whatever the game mod is): the
engine derives the mod id from it, and clients must match the version.

## Configuration (environment variables)

| Variable | Meaning |
|---|---|
| `REALIP_LISTEN_PORT` | The public port the front door binds (the port players connect to). |
| `REALIP_UPSTREAM_PORT` | The engine's port (set `Server.ListenPort` to the same). Must differ from the listen port. |
| `REALIP_TRUSTED` | Comma-separated CIDRs of peers allowed to send a PROXY header. Bare addresses are host routes. Empty: nobody is trusted. |
| `REALIP_TRUST_MAX_PREFIX` | Optional `"<v4 bits>,<v6 bits>"` cap on prefix width, default `32,128`: only host routes. Widen only with a reason. |
| `REALIP_MAX_CONNECTIONS` | Maximum concurrently relayed connections, default `64`. A connection over the cap is closed at the door and never reaches the engine. |
| `REALIP_MAX_CONNECTIONS_PER_IP` | Maximum concurrently relayed connections from one client address, default `8`. `0` disables the per-address cap. For a trusted peer the address is the real client address its PROXY header names (a cap on the proxy's own address would throttle every player behind it together); for an untrusted peer it is the peer's own address. |
| `REALIP_PER_IP_V6_PREFIX` | IPv6 prefix length the per-address cap keys on, default `64`: addresses inside one /64 share one bucket, so one subscriber cannot spread the cap over each of its full addresses. That is all it buys: an ISP that delegates a customer a wider prefix (a /60, /56 or /48) still gets one bucket per /64 inside it, so that one customer can hold several buckets' worth of slots — key a wider prefix here (e.g. `56`) or lean on `REALIP_MAX_CONNECTIONS` if that matters. `128` keys the full address. IPv4 is always keyed on the full address. |
| `REALIP_IDLE_TIMEOUT` | Seconds a relayed connection may stay silent before both sides are closed, default `300`. `0` disables the idle timeout. |
| `REALIP_TOTAL_TIMEOUT` | Seconds a relayed connection may live in total, default `0` (unlimited): a game may take as long as it takes; the idle timeout bounds dead connections. Enforced independently of the idle timeout: with the idle timeout disabled, the total deadline still ends the connection. |

Any invalid value fails the server start on purpose: a front door that
cannot do its job must not run half-blind.

Example (a proxy whose measured address is `203.0.113.7`, engine on the
internal port `11234`, players on `1234`):

```sh
REALIP_LISTEN_PORT=1234 REALIP_UPSTREAM_PORT=11234 \
REALIP_TRUSTED=203.0.113.7/32
```

## The trust model, and what must never be trusted

A PROXY header is a claim: "this connection really came from `<src>`".
Whoever is allowed to send one can claim any address at all — including
another player's, a banned address's or a friend's. The trust list is
therefore not "networks I like" but exactly the addresses a header can
physically arrive from.

- Put only **measured, individual addresses** in the list — normally the
  reverse proxy's address as a `/32` (or `/128` for IPv6). The
  configuration rejects anything wider than the cap (`REALIP_TRUST_MAX_PREFIX`)
  unless the cap is widened explicitly.
- **Never trust a pod, container or LAN range.** In a clustered or
  containerised deployment, *anything* inside that network can usually
  reach the server directly — including untrusted clients' game pods, side
  cars and other tenants. A wide trust entry there is an IP-spoofing
  invitation: any peer inside the range can forge a header and take over
  another player's address (or dodge a ban by claiming one).
- Trusting the proxy's *source* address is safe only when traffic to the
  server is funnelled through the proxy (an ingress source-range lock or
  firewall) — otherwise a client could bypass the proxy, connect directly,
  and — as a trusted-looking peer — send its own header.
- An untrusted peer is never parsed. Its bytes flow to the engine untouched
  (which is why a non-proxy client never breaks), and the address the lobby
  sees is the peer's own.

### Firewall the engine's internal port

The front door forwards to the engine on the internal port
(`Server.ListenPort`). The engine itself accepts connections from any
address that can reach it, so anything that can open a TCP connection to
the internal port reaches the engine directly, skipping the front door's
trust checks, header parsing, bans and connection caps. The trait kicks
such connections at join time (they never come from the front door's
loopback sockets, so they have no mapping), but a kicked connection was
still announced and logged - and one that came from loopback could
otherwise race for another connection's port.

Make the internal port unreachable except from the front door:

- bind or firewall it to loopback (a host firewall rule, a container or
  pod network policy, or the reverse proxy host's own packet filter);
- in a clustered or containerised deployment, remember that *anything
  inside the network* can usually reach the port - the loopback check at
  join time is the last line of defence, not a substitute for the rule.

### Known limits, left as they are

- The connection caps bound concurrency, not abuse: connections that never
  join a lobby but keep sending a byte within the idle window can hold the
  global cap's slots indefinitely. A "must have joined within N seconds"
  rule would close that; it is deliberately not implemented.
- Every refusal logs one line, and the trait copies them into the server
  log, so a connect flood grows the log at the attacker's rate. Aggregate
  or rate-limit the `realip:` lines where log retention matters.
- The front-door options are read once at start and kept by reference: a
  library caller that later weakens them (say, `ConnectTimeoutMs = -1`) is
  not re-validated. The server trait never touches them after start.

## Measuring the proxy's source address

Don't guess the list; measure it. With the mod installed and
`REALIP_TRUSTED` **empty**, join from each path the server is reachable
through (LAN, tunnel, public relay). The front door logs every peer:

```
realip: untrusted peer 198.51.100.7:50250 passes through unparsed
```

Joins still work with an empty list (the address is the peer's own, which
today is whatever the platform substituted), so you can watch a normal
session. Collect the addresses that appear — one per path, once per
network hop that terminates TCP — and put exactly those, as `/32`s, into
`REALIP_TRUSTED`. If a load balancer's traffic arrives from several
machines (an anycast/secondary proxy), measure each one.

## Privacy

- `Session.Client.IPAddress` (the full address) is never sent to clients;
  it stays in the server log only. The engine's `AnonymizedIPAddress` and
  `Location`, on the other hand, **are** sent to every player.
- `Server.ShareAnonymizedIPs=True` (a common default) shows players each
  other's anonymised `/24` (`203.0.113.*`) in the player tooltip. Once real
  addresses flow, that is real geography. If that is unwanted, set
  `Server.ShareAnonymizedIPs=False`; the anonymised field is then left
  empty.
- `Server.EnableGeoIP=True` shows each player's country to everyone. Keep
  it off unless you want that.
- The server log keeps full addresses. Back up and retain it like any other
  log that holds personal data.

## Upgrading to a new OpenRA release

The DLL is built against one release's `OpenRA.Game.dll` and
`OpenRA.Mods.Common.dll`. When the server moves to a new release:

1. Take the new release asset from this project (a tag build), verify its
   `SHA256SUMS` entry.
2. Repeat the installation steps above with the new release's
   `squashfs-root/usr/lib/openra/` (the `sed` re-runs on the new mod
   directory; nothing to merge).
3. Smoke-test with a real client: join, check the `realip:` line, kick with
   temp-ban, confirm the rejoin is refused, confirm another address can
   still join.
4. **Re-verify the two engine behaviours the mod relies on.** They are
   public API in practice, not promises, so check them in the new release's
   source:
   - `Session.Client.IPAddress` is still a mutable field (the mod writes it
     in `ClientJoined`; the engine must not have frozen it or moved it);
   - `IClientJoined.ClientJoined` still runs **before** the lobby's first
     `SyncLobbyInfo()` after a client is validated (otherwise the first
     lobby sync would go out with the platform address).

## Development

- `src/ProxyProtocol` — reader, CIDR set, front door. No OpenRA dependency.
- `src/OpenRA.Mods.RealIP` — the server trait; the library is shared in by
  source so the engine loads a single DLL.
- `tests/ProxyProtocol.Tests` — unit tests (v1, v2 TCP4/TCP6, LOCAL,
  truncated, oversize, slow-loris, untrusted pass-through, bans) over
  loopback sockets.
- CI builds and tests every PR, runs an integration smoke against the real
  pinned release's dedicated server, and builds twice to check the result
  is byte-for-byte reproducible. A tag build attaches `OpenRA.Mods.RealIP.dll`
  and `SHA256SUMS` to the release.

## Licence

GPL-3.0-or-later, like OpenRA: the trait links against OpenRA's GPL
assemblies. See [LICENSE](LICENSE).
