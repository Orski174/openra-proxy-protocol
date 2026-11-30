#region Copyright & License Information
/*
 * Copyright 2026 The openra-proxy-protocol authors
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your
 * option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General
 * Public License for more details.
 */
#endregion

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using OpenRA;
using OpenRA.Network;
using OpenRA.Server;
using ProxyProtocol;

namespace OpenRA.Mods.RealIP
{
	// "Server" is both the engine's server type (OpenRA.Server.Server) and a
	// namespace nested in OpenRA; the alias must be declared inside the
	// namespace to win the name lookup at this level.
	using Server = OpenRA.Server.Server;

	/// <summary>
	/// A dedicated-server trait that puts players' real addresses into the
	/// lobby. It starts the PROXY-protocol front door on the public port,
	/// reads the configuration from environment variables, and on every
	/// client join - which the engine runs before the lobby first syncs -
	/// stamps the mapped real address into the client record:
	///  - IPAddress, the full address the ban and temp-ban lists match;
	///  - AnonymizedIPAddress, only when the server shares anonymised IPs;
	///  - Location, only when GeoIP is enabled.
	///
	/// A client is kicked on the next tick when:
	///  - no mapping exists for its connection (a bug, or a connection that
	///    did not come through the front door - see below);
	///  - its address is banned or temp-banned (defence in depth: the front
	///    door checked the same list before forwarding, but bans can change
	///    between there and here);
	///  - its address would be a fallback one (loopback or a trusted
	///    proxy's): temp-banning such a record would lock out the proxy or
	///    the host itself, so failing closed here is the only safe option.
	///
	/// Only the front door's own outbound sockets reach the engine with a
	/// mapping, and they all originate on loopback; the mapping is keyed on
	/// the full upstream local endpoint and exists only while that socket
	/// lives. A direct connection to the engine's internal port - from a
	/// cluster neighbour, a sidecar or the LAN - therefore gets no mapping
	/// and is kicked; firewall the internal port as well (see the README).
	///
	/// The engine builds a new Server - and a new set of traits - for every
	/// game, but the public port must survive between games, so the front
	/// door is static and re-configured per game.
	/// </summary>
	public class RealIPFrontDoor : ServerTrait, INotifyServerStart, IClientJoined, ITick
	{
		const string ListenPortEnv = "REALIP_LISTEN_PORT";
		const string UpstreamPortEnv = "REALIP_UPSTREAM_PORT";
		const string TrustedEnv = "REALIP_TRUSTED";
		const string MaxPrefixEnv = "REALIP_TRUST_MAX_PREFIX";
		const string MaxConnectionsEnv = "REALIP_MAX_CONNECTIONS";
		const string MaxConnectionsPerIpEnv = "REALIP_MAX_CONNECTIONS_PER_IP";
		const string PerIpV6PrefixEnv = "REALIP_PER_IP_V6_PREFIX";
		const string IdleTimeoutEnv = "REALIP_IDLE_TIMEOUT";
		const string TotalTimeoutEnv = "REALIP_TOTAL_TIMEOUT";

		static FrontDoor door;
		static readonly object DoorLock = new object();

		// Tick and ClientJoined both run on the engine's single server
		// thread, so no lock is needed for the pending list.
		readonly List<Connection> pendingKicks = new List<Connection>();

		public void ServerStarted(Server server)
		{
			lock (DoorLock)
			{
				if (door == null)
				{
					var config = FrontDoorConfig.FromEnvironment();
					if (config.UpstreamPort != server.Settings.ListenPort)
						throw new InvalidOperationException(
							$"{UpstreamPortEnv} ({config.UpstreamPort}) must equal Server.ListenPort ({server.Settings.ListenPort}): " +
							"the front door forwards to the engine's own port.");

					// Dual-mode wildcard: IPv4 and IPv6 players on one port.
					// On a host without IPv6 sockets, fall back to IPv4-only
					// rather than refusing to start.
					try
					{
						door = FrontDoor.Start(
							new IPEndPoint(IPAddress.IPv6Any, config.ListenPort),
							IPAddress.Loopback,
							config.UpstreamPort,
							config.Trusted,
							IsBanned(server),
							config.TrustedDescription,
							config.Options);
					}
					catch (SocketException)
					{
						door = FrontDoor.Start(
							new IPEndPoint(IPAddress.Any, config.ListenPort),
							IPAddress.Loopback,
							config.UpstreamPort,
							config.Trusted,
							IsBanned(server),
							config.TrustedDescription,
							config.Options);
					}
				}
				else
				{
					// A new Server instance owns fresh temp-bans.
					door.SetBanChecker(IsBanned(server));
				}
			}
		}

		public void ClientJoined(Server server, Connection conn)
		{
			if (door == null)
			{
				// ServerStarted always runs first for a dedicated server.
				// Fail closed rather than stamp a wrong address.
				pendingKicks.Add(conn);
				return;
			}

			var endpoint = Normalize(conn.EndPoint as IPEndPoint);
			if (endpoint == null || !IPAddress.IsLoopback(endpoint.Address))
			{
				// Every connection the front door forwards to the engine
				// comes from the door's own outbound socket, which binds
				// loopback. Anything else here is a direct connection to
				// the internal port; it gets no mapping and is kicked so it
				// can never claim another player's address.
				Log.Write("server", $"realip: {conn.EndPoint} did not come through the front door; kicking the client");
				pendingKicks.Add(conn);
				return;
			}

			IPEndPoint real;
			if (!door.TryTake(endpoint, out real))
			{
				Log.Write("server", $"realip: no real-address mapping for {conn.EndPoint}; kicking the client");
				pendingKicks.Add(conn);
				return;
			}

			// Defence in depth: the front door already checked the same
			// list under this lock, but bans and temp-bans can change
			// between there and the join.
			if (IsBanned(server)(real.Address.ToString()))
			{
				Log.Write("server", $"realip: {real.Address} is banned; kicking the client");
				pendingKicks.Add(conn);
				return;
			}

			// Never stamp a fallback address (the proxy's own SNAT address
			// or loopback) into a client record: a temp-ban of that record
			// would ban the proxy or the host itself and lock every player
			// out. With the header kinds handled at the door this cannot
			// happen; if it ever does, fail closed.
			if (IPAddress.IsLoopback(real.Address) || door.IsTrusted(real.Address))
			{
				Log.Write("server", $"realip: refusing to stamp the fallback address {real.Address}; kicking the client");
				pendingKicks.Add(conn);
				return;
			}

			var client = server.GetClient(conn);
			if (client == null)
				return;

			// Match the engine's own formatting of IPAddress so the ban and
			// temp-ban lists compare equal against it.
			client.IPAddress = real.Address.ToString();
			client.AnonymizedIPAddress = server.Settings.ShareAnonymizedIPs ? Session.AnonymizeIP(real.Address) : null;
			client.Location = server.Settings.EnableGeoIP ? GeoIP.LookupCountry(real.Address) : null;

			Log.Write("server", $"realip: client {conn.PlayerIndex} '{client.Name}' is {real.Address} (arrived as {endpoint})");
		}

		public void Tick(Server server)
		{
			// Forward the front door's own lines into the server log.
			if (door != null)
				foreach (var line in door.TakeLogLines())
					Log.Write("server", line);

			if (pendingKicks.Count == 0)
				return;

			// Drop outside the ClientJoined loop so the remaining traits
			// never see a dropped client.
			foreach (var conn in pendingKicks)
				server.DropClient(conn);

			pendingKicks.Clear();
		}

		/// <summary>
		/// The ban predicate the front door calls, under the lobby lock, for
		/// every parsed client address before the engine sees the
		/// connection.</summary>
		static Func<string, bool> IsBanned(Server server)
		{
			return address =>
			{
				// Same lock the lobby commands use to read the temp-ban list.
				lock (server.LobbyInfo)
					return server.Settings.Ban.Union(server.TempBans).Contains(address);
			};
		}

		static IPEndPoint Normalize(IPEndPoint endpoint)
		{
			if (endpoint == null)
				return null;

			var address = endpoint.Address;
			if (address.IsIPv4MappedOnIPv6())
				address = address.MapToIPv4();

			return ReferenceEquals(address, endpoint.Address) ? endpoint : new IPEndPoint(address, endpoint.Port);
		}

		/// <summary>Environment-variable configuration, validated up front:
		/// any problem throws, which fails the server start rather than run
		/// with a front door that cannot do its job.</summary>
		sealed class FrontDoorConfig
		{
			public int ListenPort;
			public int UpstreamPort;
			public CidrSet Trusted;
			public string TrustedDescription;
			public FrontDoorOptions Options;

			public static FrontDoorConfig FromEnvironment()
			{
				var listenPort = ReadPort(ListenPortEnv);
				var upstreamPort = ReadPort(UpstreamPortEnv);
				if (listenPort == upstreamPort)
					throw new InvalidOperationException(
						$"{ListenPortEnv} and {UpstreamPortEnv} must differ: the front door owns the public port and forwards to the engine's port.");

				var trustedRaw = Environment.GetEnvironmentVariable(TrustedEnv);
				var maxPrefixRaw = Environment.GetEnvironmentVariable(MaxPrefixEnv);

				var maxPrefixV4 = 32;
				var maxPrefixV6 = 128;
				if (!string.IsNullOrWhiteSpace(maxPrefixRaw))
				{
					var parts = maxPrefixRaw.Split(',');
					if (parts.Length != 2 || !int.TryParse(parts[0], out maxPrefixV4) || !int.TryParse(parts[1], out maxPrefixV6)
						|| maxPrefixV4 < 0 || maxPrefixV4 > 32 || maxPrefixV6 < 0 || maxPrefixV6 > 128)
						throw new InvalidOperationException(
							$"{MaxPrefixEnv} must be '<v4 bits>,<v6 bits>' (e.g. '32,128'); got '{maxPrefixRaw}'.");
				}

				var entries = new List<string>();
				if (!string.IsNullOrWhiteSpace(trustedRaw))
				{
					foreach (var entry in trustedRaw.Split(','))
					{
						var trimmed = entry.Trim();
						if (trimmed.Length > 0)
							entries.Add(trimmed);
					}
				}

				var options = new FrontDoorOptions
				{
					MaxConnections = ReadCount(MaxConnectionsEnv, 64),
					MaxConnectionsPerIp = ReadCount(MaxConnectionsPerIpEnv, 8),
					MaxConnectionsPerIpV6PrefixBits = ReadPrefixBits(PerIpV6PrefixEnv, 64),
					// Timeouts are configured in seconds; 0 means unlimited.
					IdleTimeoutMs = ReadSeconds(IdleTimeoutEnv, 300),
					TotalTimeoutMs = ReadSeconds(TotalTimeoutEnv, 0),
				};
				options.Validate();

				var trusted = new CidrSet(entries, maxPrefixV4, maxPrefixV6);
				return new FrontDoorConfig
				{
					ListenPort = listenPort,
					UpstreamPort = upstreamPort,
					Trusted = trusted,
					Options = options,
					TrustedDescription = trusted.Count == 0
						? "(none: every peer passes through unparsed; joins keep their own address)"
						: string.Join(" ", entries) + $", max prefix /{maxPrefixV4} (v4) /{maxPrefixV6} (v6)"
				};
			}

			static int ReadPort(string name)
			{
				var raw = Environment.GetEnvironmentVariable(name);
				int port;
				if (string.IsNullOrWhiteSpace(raw) || !int.TryParse(raw, out port) || port < 1 || port > 65535)
					throw new InvalidOperationException($"{name} must be a port number between 1 and 65535; got '{raw ?? "(unset)"}'.");

				return port;
			}

			static int ReadCount(string name, int defaultValue)
			{
				var raw = Environment.GetEnvironmentVariable(name);
				if (string.IsNullOrWhiteSpace(raw))
					return defaultValue;

				int value;
				if (!int.TryParse(raw, out value) || value < 0)
					throw new InvalidOperationException($"{name} must be a non-negative count (0 disables the cap where that is allowed); got '{raw}'.");

				return value;
			}

			static int ReadSeconds(string name, int defaultValue)
			{
				var raw = Environment.GetEnvironmentVariable(name);
				if (string.IsNullOrWhiteSpace(raw))
					return defaultValue;

				int seconds;
				if (!int.TryParse(raw, out seconds) || seconds < 0 || seconds > int.MaxValue / 1000)
					throw new InvalidOperationException($"{name} must be a number of seconds between 0 and {int.MaxValue / 1000} (0 means unlimited); got '{raw}'.");

				return seconds * 1000;
			}

			static int ReadPrefixBits(string name, int defaultValue)
			{
				var raw = Environment.GetEnvironmentVariable(name);
				if (string.IsNullOrWhiteSpace(raw))
					return defaultValue;

				int bits;
				if (!int.TryParse(raw, out bits) || bits < 0 || bits > 128)
					throw new InvalidOperationException($"{name} must be a prefix length between 0 and 128 (IPv6 addresses sharing the prefix share one per-address bucket); got '{raw}'.");

				return bits;
			}
		}
	}
}
