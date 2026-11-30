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
using System.Net;
using System.Net.Sockets;

namespace ProxyProtocol
{
	/// <summary>
	/// A set of CIDR ranges used as the PROXY-protocol trust list.
	///
	/// The trust list answers one question only: which peers are allowed to
	/// send us a header that claims to speak for someone else. A wider range
	/// means more parties can forge a source address, so the set refuses any
	/// entry narrower entries would not justify: by default only host routes
	/// (IPv4 /32, IPv6 /128) are accepted, which is the normal case for a
	/// reverse proxy whose source address has been measured.
	/// </summary>
	public sealed class CidrSet
	{
		readonly byte[][] networks;
		readonly int[] prefixLengths;
		readonly int maxPrefixV4;
		readonly int maxPrefixV6;

		/// <summary>
		/// Build a trust set. <paramref name="entries"/> holds CIDR strings
		/// ("203.0.113.7/32", "2001:db8::1/128") or bare addresses.
		/// An entry with a prefix shorter than the matching maximum is wider
		/// than allowed and throws: fail closed at startup rather than run
		/// with a trust list broader than the operator intended.
		/// </summary>
		public CidrSet(IEnumerable<string> entries, int maxPrefixV4 = 32, int maxPrefixV6 = 128)
		{
			this.maxPrefixV4 = maxPrefixV4;
			this.maxPrefixV6 = maxPrefixV6;

			var nets = new List<byte[]>();
			var prefixes = new List<int>();
			foreach (var raw in entries ?? Array.Empty<string>())
			{
				var entry = raw?.Trim();
				if (string.IsNullOrEmpty(entry))
					continue;

				var slash = entry.IndexOf('/');
				var addressPart = slash < 0 ? entry : entry.Substring(0, slash);
				var prefixPart = slash < 0 ? null : entry.Substring(slash + 1);

				byte[] address;
				try
				{
					address = IPAddress.Parse(addressPart).GetAddressBytes();
				}
				catch (FormatException e)
				{
					throw new FormatException($"Invalid address in trust list: '{raw}'.", e);
				}

				var isV4 = address.Length == 4;
				var maxBits = isV4 ? maxPrefixV4 : maxPrefixV6;
				var bits = isV4 ? 32 : 128;

				int prefix;
				if (prefixPart == null)
					prefix = bits; // bare address: host route
				else if (!int.TryParse(prefixPart, out prefix) || prefix < 0 || prefix > bits)
					throw new FormatException($"Invalid prefix length in trust list entry '{raw}'.");

				if (prefix < maxBits)
					throw new ArgumentException(
						$"Trust list entry '{raw}' is wider than the allowed /{maxBits}. " +
						"Trust only measured individual addresses.");

				nets.Add(address);
				prefixes.Add(prefix);
			}

			networks = nets.ToArray();
			prefixLengths = prefixes.ToArray();
		}

		public int Count => networks.Length;

		/// <summary>Does <paramref name="address"/> fall inside the trust set?</summary>
		public bool Contains(IPAddress address)
		{
			if (address == null)
				return false;

			// Treat an IPv4-mapped IPv6 address as plain IPv4 so that a
			// /32 stays a /32 no matter which socket family it arrives on.
			if (address.IsIPv4MappedOnIPv6())
				address = address.MapToIPv4();

			var bytes = address.GetAddressBytes();
			for (var i = 0; i < networks.Length; i++)
			{
				if (networks[i].Length != bytes.Length)
					continue;

				if (PrefixMatches(networks[i], prefixLengths[i], bytes))
					return true;
			}

			return false;
		}

		/// <summary>Does <paramref name="endpoint"/>'s address fall inside the trust set?</summary>
		public bool Contains(IPEndPoint endpoint)
		{
			return endpoint != null && Contains(endpoint.Address);
		}

		static bool PrefixMatches(byte[] network, int prefix, byte[] address)
		{
			var fullBytes = prefix / 8;
			for (var i = 0; i < fullBytes; i++)
				if (network[i] != address[i])
					return false;

			var remainder = prefix % 8;
			if (remainder == 0)
				return true;

			var mask = (byte)(0xFF << (8 - remainder));
			return (network[fullBytes] & mask) == (address[fullBytes] & mask);
		}
	}

	static class SocketAddressExtensions
	{
		// netstandard2.0 has no IPAddress.IsIPv4MappedOnIPv6 property; the
		// check is just the well-known ::ffff:0:0/96 prefix.
		public static bool IsIPv4MappedOnIPv6(this IPAddress address)
		{
			if (address.AddressFamily != AddressFamily.InterNetworkV6)
				return false;

			var bytes = address.GetAddressBytes();
			for (var i = 0; i < 10; i++)
				if (bytes[i] != 0)
					return false;

			return bytes[10] == 0xFF && bytes[11] == 0xFF;
		}
	}
}
