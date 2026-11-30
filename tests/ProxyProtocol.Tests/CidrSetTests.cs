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
using System.Net;
using Xunit;

namespace ProxyProtocol.Tests
{
	public class CidrSetTests
	{
		[Fact]
		public void BareAddressMatchesItselfOnly()
		{
			var set = new CidrSet(new[] { "203.0.113.10" });
			Assert.True(set.Contains(IPAddress.Parse("203.0.113.10")));
			Assert.False(set.Contains(IPAddress.Parse("203.0.113.11")));
			Assert.False(set.Contains(IPAddress.Parse("203.0.112.10")));
		}

		[Fact]
		public void HostRouteMatchesOnlyItsAddress()
		{
			var set = new CidrSet(new[] { "203.0.113.10/32", "2001:db8::1/128" });
			Assert.True(set.Contains(IPAddress.Parse("203.0.113.10")));
			Assert.True(set.Contains(IPAddress.Parse("2001:db8::1")));
			Assert.False(set.Contains(IPAddress.Parse("203.0.113.11")));
			Assert.False(set.Contains(IPAddress.Parse("2001:db8::2")));
		}

		[Fact]
		public void Ipv4MappedAddressMatchesTheIpv4Entry()
		{
			var set = new CidrSet(new[] { "203.0.113.10/32" });
			Assert.True(set.Contains(IPAddress.Parse("::ffff:203.0.113.10")));
			Assert.False(set.Contains(IPAddress.Parse("::ffff:203.0.113.11")));
		}

		[Fact]
		public void FamilyMismatchDoesNotMatch()
		{
			var set = new CidrSet(new[] { "203.0.113.10/32" });
			Assert.False(set.Contains(IPAddress.Parse("2001:db8::1")));
		}

		[Fact]
		public void EmptySetTrustsNothing()
		{
			var set = new CidrSet(new string[0]);
			Assert.Equal(0, set.Count);
			Assert.False(set.Contains(IPAddress.Parse("203.0.113.10")));
			Assert.False(set.Contains(IPAddress.Loopback));
		}

		[Fact]
		public void WiderThanAllowedEntryIsRejected()
		{
			Assert.Throws<ArgumentException>(() => new CidrSet(new[] { "203.0.113.0/24" }));
			Assert.Throws<ArgumentException>(() => new CidrSet(new[] { "2001:db8::/64" }));
		}

		[Fact]
		public void OperatorMayExplicitlyAllowWiderEntries()
		{
			var set = new CidrSet(new[] { "203.0.113.0/24" }, maxPrefixV4: 24);
			Assert.True(set.Contains(IPAddress.Parse("203.0.113.10")));
			Assert.True(set.Contains(IPAddress.Parse("203.0.113.254")));
			Assert.False(set.Contains(IPAddress.Parse("203.0.114.10")));
		}

		[Fact]
		public void InvalidEntriesAreRejected()
		{
			Assert.Throws<FormatException>(() => new CidrSet(new[] { "not-an-address" }));
			Assert.Throws<FormatException>(() => new CidrSet(new[] { "203.0.113.10/33" }));
			Assert.Throws<FormatException>(() => new CidrSet(new[] { "203.0.113.10/two" }));
		}

		[Fact]
		public void EndPointOverloadUsesTheAddress()
		{
			var set = new CidrSet(new[] { "203.0.113.10/32" });
			Assert.True(set.Contains(new IPEndPoint(IPAddress.Parse("203.0.113.10"), 1234)));
			Assert.False(set.Contains(new IPEndPoint(IPAddress.Parse("203.0.113.11"), 1234)));
		}
	}
}
