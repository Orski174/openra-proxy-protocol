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
	/// A client whose mapping is missing (only a bug can cause that, since
	/// every accepted connection is mapped before a byte is forwarded) is
	/// kicked on the next tick.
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
					door = FrontDoor.Start(
						new IPEndPoint(IPAddress.IPv6Any, config.ListenPort),
						IPAddress.Loopback,
						config.UpstreamPort,
						config.Trusted,
						IsBanned(server),
						config.TrustedDescription);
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
			IPEndPoint real;
			if (door == null)
			{
				// ServerStarted always runs first for a dedicated server.
				// Fail closed rather than stamp a wrong address.
				pendingKicks.Add(conn);
				return;
			}

			var endpoint = conn.EndPoint as IPEndPoint;
			if (endpoint == null || !door.TryTake(endpoint.Port, out real))
			{
				Log.Write("server", $"realip: no real-address mapping for {conn.EndPoint}; kicking the client");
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

		/// <summary>Environment-variable configuration, validated up front:
		/// any problem throws, which fails the server start rather than run
		/// with a front door that cannot do its job.</summary>
		sealed class FrontDoorConfig
		{
			public int ListenPort;
			public int UpstreamPort;
			public CidrSet Trusted;
			public string TrustedDescription;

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

				var trusted = new CidrSet(entries, maxPrefixV4, maxPrefixV6);
				return new FrontDoorConfig
				{
					ListenPort = listenPort,
					UpstreamPort = upstreamPort,
					Trusted = trusted,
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
		}
	}
}
