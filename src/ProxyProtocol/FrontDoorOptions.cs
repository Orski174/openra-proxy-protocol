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

namespace ProxyProtocol
{
	/// <summary>
	/// Resource limits for the front door. Every connection costs a thread
	/// and two file descriptors, so an unbounded door is a denial-of-service
	/// target: these caps bound connections, per source address and time,
	/// and a connection that hits one is refused or closed gracefully —
	/// never the server process.
	/// </summary>
	public sealed class FrontDoorOptions
	{
		/// <summary>Maximum concurrently relayed connections. A further
		/// connection is closed at the door without reaching the engine.
		/// 0 is not allowed: the cap must exist.</summary>
		public int MaxConnections = 64;

		/// <summary>Maximum concurrently relayed connections from one
		/// client address. For a trusted peer the address is the real
		/// client address its header names (counting the proxy's own
		/// address instead would throttle every player behind it
		/// together); for an untrusted peer it is the peer's own address.
		/// 0 disables the per-address cap.</summary>
		public int MaxConnectionsPerIp = 8;

		/// <summary>IPv6 addresses that share this prefix length share one
		/// per-address bucket. The default /64 matches how addresses are
		/// handed out in practice (one subscriber, one /64), so a single
		/// subscriber cannot hold one slot per full address and quietly
		/// defeat the cap. 128 keys the full address. IPv4 is always
		/// keyed on the full address.</summary>
		public int MaxConnectionsPerIpV6PrefixBits = 64;

		/// <summary>Timeout for the upstream connect to the engine.</summary>
		public int ConnectTimeoutMs = 10000;

		/// <summary>Overall time budget for a trusted peer's PROXY header.</summary>
		public int HandshakeTimeoutMs = ProxyHeaderReader.DefaultTimeoutMs;

		/// <summary>How long a relayed connection may stay silent before it
		/// is closed. 0 disables the idle timeout.</summary>
		public int IdleTimeoutMs = 300000;

		/// <summary>How long a relayed connection may live in total. 0
		/// (the default) means unlimited: a game may take as long as it
		/// takes, and the idle timeout bounds truly dead connections.</summary>
		public int TotalTimeoutMs = 0;

		public void Validate()
		{
			if (MaxConnections < 1)
				throw new ArgumentException("MaxConnections must be at least 1: the cap must exist.");
			if (MaxConnectionsPerIp < 0)
				throw new ArgumentException("MaxConnectionsPerIp must not be negative (0 disables it).");
			if (MaxConnectionsPerIpV6PrefixBits < 0 || MaxConnectionsPerIpV6PrefixBits > 128)
				throw new ArgumentException("MaxConnectionsPerIpV6PrefixBits must be a prefix length between 0 and 128.");
			if (ConnectTimeoutMs <= 0)
				throw new ArgumentException("ConnectTimeoutMs must be positive.");
			if (HandshakeTimeoutMs <= 0)
				throw new ArgumentException("HandshakeTimeoutMs must be positive.");
			if (IdleTimeoutMs < 0)
				throw new ArgumentException("IdleTimeoutMs must not be negative (0 disables it).");
			if (TotalTimeoutMs < 0)
				throw new ArgumentException("TotalTimeoutMs must not be negative (0 disables it).");
		}
	}
}
