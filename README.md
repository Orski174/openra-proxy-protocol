# openra-proxy-protocol

A small add-on for OpenRA dedicated servers that sit behind a PROXY-protocol
proxy (HAProxy, nginx stream, Traefik, …): a standalone PROXY v1/v2 header
reader, a TCP front door that owns the server's public port and forwards
clean connections to the engine on an internal port, and a server trait
(`RealIPFrontDoor`, `OpenRA.Mods.RealIP.dll`) that writes each player's real
IP into the lobby client record before the lobby syncs, so bans, temp-bans,
anonymised `/24`s and GeoIP work on real addresses instead of the proxy's.
It ships no engine changes: it is built against the pinned release's own
`OpenRA.Game.dll` and `OpenRA.Mods.Common.dll` and loaded through a
server-only overlay mod, so stock clients are unaffected. Licensed
GPL-3.0-or-later, the same as OpenRA, because the DLL links against OpenRA's
GPL assemblies. See the README on the [`realip-dll`](https://github.com/Orski174/openra-proxy-protocol/tree/realip-dll)
branch (pending merge) for install, configuration and the trust model.
