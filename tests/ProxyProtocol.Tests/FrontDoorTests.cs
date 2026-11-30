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
using System.Text;
using System.Threading;
using Xunit;

// The front-door tests assert process-wide resource behaviour (the failed
// upstream connect must not leak a file descriptor), which only means
// something when no other test class is opening its own sockets at the
// same time: run the assembly's test collections one at a time.
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace ProxyProtocol.Tests
{
	/// <summary>
	/// Front-door behaviour over loopback sockets: the "upstream" is an echo
	/// server standing in for the game engine.
	/// </summary>
	public class FrontDoorTests : IDisposable
	{
		readonly EchoServer upstream;
		readonly FrontDoor door;
		readonly HashSet<string> banned = new HashSet<string>();

		public FrontDoorTests()
		{
			upstream = new EchoServer();
			door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0),
				IPAddress.Loopback,
				upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }),
				IsBanned,
				"127.0.0.1/32 (tests)");
		}

		bool IsBanned(string address)
		{
			lock (banned)
				return banned.Contains(address);
		}

		public int ListenPort => ((IPEndPoint)door.ListenEndPoint).Port;

		public void Dispose()
		{
			door.Dispose();
			upstream.Dispose();
		}

		static IPEndPoint V2Source(byte[] address, ushort port)
		{
			return new IPEndPoint(new IPAddress(address), port);
		}

		[Fact]
		public void TrustedPeerWithV2HeaderMapsTheClaimedAddress()
		{
			var client = Connect();
			try
			{
				var header = TestAddresses.V2(0x01, 0x11,
					TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40000, (ushort)ListenPort);
				client.Send(header, SocketFlags.None);
				client.Send(Encoding.ASCII.GetBytes("hello"), SocketFlags.None);

				WaitForPayload("hello");
				var reply = ReadSome(client);
				Assert.Equal("hello", Encoding.ASCII.GetString(reply));

				// The echo server's remote endpoint is the upstream connection's
				// local endpoint; the door must have mapped it to the claimed
				// source, and the mapping is consumed exactly once.
				var upstreamPeer = LastSeenEndpoint();
				Assert.True(door.TryTake(upstreamPeer, out var real));
				Assert.Equal(TestAddresses.DocV4a, real.Address.ToString());
				Assert.False(door.TryTake(upstreamPeer, out _));
			}
			finally
			{
				client.Close();
			}
		}

		[Fact]
		public void TrustedPeerWithV1HeaderMapsTheClaimedAddress()
		{
			var client = Connect();
			try
			{
				var header = TestAddresses.V1("TCP4", TestAddresses.DocV4b, "198.51.100.7", 40001, ListenPort);
				client.Send(Encoding.ASCII.GetBytes(header + "payload"), SocketFlags.None);

				WaitForPayload("payload");
				var upstreamPeer = LastSeenEndpoint();
				Assert.True(door.TryTake(upstreamPeer, out var real));
				Assert.Equal(TestAddresses.DocV4b, real.Address.ToString());
			}
			finally
			{
				client.Close();
			}
		}

		[Fact]
		public void UntrustedPeerPassesThroughUnparsed()
		{
			// Start a second door that trusts nothing.
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new string[0]), IsBanned, "(none)"))
			{
				var client = Connect(door);
				try
				{
					// Send a header-looking payload plus real data. The door
					// must not parse any of it; everything flows to the echo.
					var payload = "PROXY TCP4 203.0.113.99 198.51.100.7 1 2\r\nRAW";
					client.Send(Encoding.ASCII.GetBytes(payload), SocketFlags.None);

					WaitForPayload(payload);

					var upstreamPeer = LastSeenEndpoint();
					// The untrusted peer keeps its own address.
					Assert.True(door.TryTake(upstreamPeer, out var real));
					Assert.Equal(IPAddress.Loopback, real.Address);
				}
				finally
				{
					client.Close();
				}
			}
		}

		[Fact]
		public void TrustedPeerSendingGarbageIsClosedWithoutReachingTheEngine()
		{
			var client = Connect();
			try
			{
				client.Send(Encoding.ASCII.GetBytes("GARBAGE\r\n"), SocketFlags.None);

				Assert.True(WaitForClose(client));
				Assert.Empty(upstream.SeenPayloads); // nothing was forwarded
				Assert.Empty(SeenEndpoints());       // the engine was never contacted
			}
			finally
			{
				client.Close();
			}
		}

		[Fact]
		public void BannedAddressIsClosedWithoutReachingTheEngine()
		{
			lock (banned)
				banned.Add(TestAddresses.DocV4a);

			var client = Connect();
			try
			{
				var header = TestAddresses.V2(0x01, 0x11,
					TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40002, (ushort)ListenPort);
				client.Send(header, SocketFlags.None);

				Assert.True(WaitForClose(client));
				Assert.Empty(upstream.SeenPayloads);
				Assert.Empty(SeenEndpoints());
			}
			finally
			{
				client.Close();
			}
		}

		[Fact]
		public void UnbannedPeerReachesTheEngine()
		{
			var client = Connect();
			try
			{
				var header = TestAddresses.V2(0x01, 0x11,
					TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40003, (ushort)ListenPort);
				client.Send(header, SocketFlags.None);
				client.Send(Encoding.ASCII.GetBytes("join"), SocketFlags.None);

				WaitForPayload("join");
				Assert.NotEmpty(SeenEndpoints());
			}
			finally
			{
				client.Close();
			}
		}

		[Fact]
		public void MappingIsOnlyIssuedOncePerConnection()
		{
			var client = Connect();
			try
			{
				var header = TestAddresses.V2(0x01, 0x11,
					TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40004, (ushort)ListenPort);
				client.Send(header, SocketFlags.None);
				client.Send(Encoding.ASCII.GetBytes("x"), SocketFlags.None);
				WaitForPayload("x");

				var upstreamPeer = LastSeenEndpoint();
				Assert.True(door.TryTake(upstreamPeer, out var first));
				Assert.Equal(TestAddresses.DocV4a, first.Address.ToString());
				// A second join attempt through the same (now consumed) port
				// must not resolve: the mapping is per connection.
				Assert.False(door.TryTake(upstreamPeer, out _));
			}
			finally
			{
				client.Close();
			}
		}

		[Fact]
		public void V2LocalHealthCheckIsClosedWithoutReachingTheEngine()
		{
			var client = Connect();
			try
			{
				client.Send(TestAddresses.V2Local(), SocketFlags.None);

				Assert.True(WaitForClose(client));
				Assert.Empty(upstream.SeenPayloads);
				Assert.Empty(SeenEndpoints());
			}
			finally
			{
				client.Close();
			}
		}

		[Fact]
		public void V1UnknownHeaderFailsClosed()
		{
			var client = Connect();
			try
			{
				client.Send(Encoding.ASCII.GetBytes("PROXY UNKNOWN\r\n"), SocketFlags.None);

				Assert.True(WaitForClose(client));
				Assert.Empty(upstream.SeenPayloads);
				Assert.Empty(SeenEndpoints());
			}
			finally
			{
				client.Close();
			}
		}

		[Fact]
		public void UpstreamCloseEndsTheWholeRelay()
		{
			// An "engine" that closes every connection immediately: the
			// relay must end for the client too, without the client having
			// to send anything - a kicked or banned player must be
			// disconnected at the TCP level right away.
			using (var closingUpstream = new ClosingServer())
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, closingUpstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)"))
			{
				var client = Connect(door);
				try
				{
					var header = TestAddresses.V2(0x01, 0x11,
						TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40005,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					client.Send(header, SocketFlags.None);

					// The engine closed; the client must see the connection
					// end without sending anything further.
					Assert.True(WaitForClose(client));
					Assert.Equal(1, closingUpstream.SeenConnections);
				}
				finally
				{
					client.Close();
				}
			}
		}

		[Fact]
		public void IdleConnectionIsDroppedAfterTheIdleTimeout()
		{
			var options = new FrontDoorOptions { IdleTimeoutMs = 500 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)", options))
			{
				var client = Connect(door);
				try
				{
					var header = TestAddresses.V2(0x01, 0x11,
						TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40006,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					client.Send(header, SocketFlags.None);

					// Nothing more is sent: the idle timeout must end the
					// relay and close both sides.
					Assert.True(WaitForClose(client));
				}
				finally
				{
					client.Close();
				}
			}
		}

		[Fact]
		public void ConnectionOverTheCapIsRefusedGracefully()
		{
			var options = new FrontDoorOptions { MaxConnections = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)", options))
			{
				var first = Connect(door);
				try
				{
					var header = TestAddresses.V2(0x01, 0x11,
						TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40007,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					first.Send(header, SocketFlags.None);
					first.Send(Encoding.ASCII.GetBytes("one"), SocketFlags.None);
					WaitForPayload("one");

					// The slot is held for as long as the first relay lives,
					// so the next connection is refused at the door - closed
					// gracefully, never reaching the engine.
					var second = Connect(door);
					try
					{
						Assert.True(WaitForClose(second));
						Assert.Equal(1, SeenEndpoints().Length);
						Assert.Equal(1, upstream.SeenPayloads.Count);
					}
					finally
					{
						second.Close();
					}
				}
				finally
				{
					first.Close();
				}
			}
		}

		[Fact]
		public void TrustedPeerClaimingDifferentAddressesPassesThePerAddressCap()
		{
			// Every connection arrives from the same raw peer (loopback here
			// stands in for the trusted proxy): the per-address cap must
			// follow the real client address the header claims, not the
			// proxy's address, or all players behind the proxy share one
			// bucket.
			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)", options))
			{
				var first = Connect(door);
				try
				{
					var firstHeader = TestAddresses.V2(0x01, 0x11,
						TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40008,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					first.Send(firstHeader, SocketFlags.None);
					first.Send(Encoding.ASCII.GetBytes("one"), SocketFlags.None);
					WaitForPayload("one");

					// A different claimed client address through the same
					// proxy passes, even at one connection per address.
					var second = Connect(door);
					try
					{
						var secondHeader = TestAddresses.V2(0x01, 0x11,
							TestAddresses.V4Bytes(TestAddresses.DocV4c), TestAddresses.V4Bytes("198.51.100.7"), 40009,
							(ushort)((IPEndPoint)door.ListenEndPoint).Port);
						second.Send(secondHeader, SocketFlags.None);
						second.Send(Encoding.ASCII.GetBytes("two"), SocketFlags.None);
						WaitForPayload("two");

						// The same claimed address again is refused after the
						// header names it - closed, never reaching the engine.
						var third = Connect(door);
						try
						{
							var thirdHeader = TestAddresses.V2(0x01, 0x11,
								TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40010,
								(ushort)((IPEndPoint)door.ListenEndPoint).Port);
							third.Send(thirdHeader, SocketFlags.None);

							Assert.True(WaitForClose(third));
							Assert.Equal(2, SeenEndpoints().Length);
							Assert.Equal(2, upstream.SeenPayloads.Count);
						}
						finally
						{
							third.Close();
						}
					}
					finally
					{
						second.Close();
					}
				}
				finally
				{
					first.Close();
				}
			}
		}

		[Fact]
		public void UntrustedPeerOverThePerAddressCapIsRefusedGracefully()
		{
			// An untrusted peer is never parsed, so its per-address slot is
			// keyed on its own address from accept time on.
			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new string[0]), IsBanned, "(none)", options))
			{
				var first = Connect(door);
				try
				{
					first.Send(Encoding.ASCII.GetBytes("one"), SocketFlags.None);
					WaitForPayload("one");

					// Same raw address, over the cap: refused at the door.
					var second = Connect(door);
					try
					{
						Assert.True(WaitForClose(second));
						Assert.Single(SeenEndpoints());
					}
					finally
					{
						second.Close();
					}
				}
				finally
				{
					first.Close();
				}
			}
		}

		[Fact]
		public void UntrustedPerAddressSlotIsReleasedOnEveryExitPath()
		{
			// The per-address slot an untrusted peer holds from accept time
			// on must come back on every path out of the handler, or a few
			// leaked slots lock the address out until a restart. Each leg
			// below exits early, then shows the same address can connect
			// again.
			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new string[0]), IsBanned, "(none)", options))
			{
				// A banned untrusted peer is closed before the engine sees
				// it - after the slot was taken at accept.
				lock (banned)
					banned.Add("127.0.0.1");
				var bannedClient = Connect(door);
				try
				{
					bannedClient.Send(Encoding.ASCII.GetBytes("banned"), SocketFlags.None);
					Assert.True(WaitForClose(bannedClient));
					Assert.Empty(SeenEndpoints());
				}
				finally
				{
					bannedClient.Close();
				}

				// The slot must have come back: the same address connects
				// again and reaches the engine once unbanned.
				lock (banned)
					banned.Remove("127.0.0.1");
				ExpectConnectReachesEngine(door, "after-ban", 40090, trusted: false);

				// A connection that ends normally must release its slot
				// too: the next connection from the same address is not
				// refused at the door.
				ExpectConnectReachesEngine(door, "first", 40091, trusted: false);
				ExpectConnectReachesEngine(door, "second", 40092, trusted: false);
			}
		}

		[Fact]
		public void UntrustedPerAddressSlotIsReleasedWhenUpstreamIsUnreachable()
		{
			// A dead engine port (the engine stops listening while a game
			// runs): the connect fails after the slot was taken at accept,
			// and the slot must still come back - attempt after attempt
			// reaches the connect stage again instead of being refused at
			// the door. While a previous attempt's slot has not been
			// released yet the door refuses the next one; such a refusal
			// is retried, and a slot that never comes back fails the count
			// below on timeout.
			var deadEngine = new EchoServer(); // only to reserve a port
			var deadPort = deadEngine.Port;
			deadEngine.Dispose();

			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, deadPort,
				new CidrSet(new string[0]), IsBanned, "(none)", options))
			{
				var reachedTheEngine = 0;
				var deadline = DateTime.UtcNow.AddSeconds(15);
				while (reachedTheEngine < 3 && DateTime.UtcNow < deadline)
				{
					var client = Connect(door);
					try
					{
						client.Send(Encoding.ASCII.GetBytes("x"), SocketFlags.None);
						WaitForClose(client);

						// The handler ran to the connect stage - and
						// released the slot afterwards: every "cannot reach
						// the engine" line is one connection that got past
						// the per-address cap.
						var reached = LogCount(door, "cannot reach the engine");
						if (reached > reachedTheEngine)
							reachedTheEngine = reached;
					}
					finally
					{
						client.Close();
					}
				}

				Assert.Equal(3, reachedTheEngine);
			}
		}

		[Fact]
		public void TrustedPerAddressSlotIsReleasedOnEveryExitPath()
		{
			// The per-address slot a trusted peer takes once its header
			// names the client must come back on every path out of the
			// handler. Each leg below exits early - or ends normally -
			// then shows the same claimed address can connect again.
			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)", options))
			{
				// A failed handshake (garbage instead of a header) closes
				// the connection fail-closed, before any slot is taken.
				var garbage = Connect(door);
				try
				{
					garbage.Send(Encoding.ASCII.GetBytes("GARBAGE\r\n"), SocketFlags.None);
					Assert.True(WaitForClose(garbage));
				}
				finally
				{
					garbage.Close();
				}

				// The claimed address is untouched by the failed handshake.
				ExpectConnectReachesEngine(door, "after-garbage", 40100, trusted: true);

				// A LOCAL health check is closed without forwarding - and
				// without holding the address's slot.
				var local = Connect(door);
				try
				{
					local.Send(TestAddresses.V2Local(), SocketFlags.None);
					Assert.True(WaitForClose(local));
				}
				finally
				{
					local.Close();
				}

				ExpectConnectReachesEngine(door, "after-local", 40101, trusted: true);

				// A banned claimed address is closed after its slot was
				// taken (the header named it first): the slot must come
				// back with the connection.
				lock (banned)
					banned.Add(TestAddresses.DocV4a);
				var bannedClient = Connect(door);
				try
				{
					var header = TestAddresses.V2(0x01, 0x11,
						TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"),
						40102, (ushort)((IPEndPoint)door.ListenEndPoint).Port);
					bannedClient.Send(header, SocketFlags.None);
					Assert.True(WaitForClose(bannedClient));
				}
				finally
				{
					bannedClient.Close();
				}

				lock (banned)
					banned.Remove(TestAddresses.DocV4a);
				ExpectConnectReachesEngine(door, "after-ban", 40103, trusted: true);

				// A connection that ends normally releases its slot too.
				ExpectConnectReachesEngine(door, "first", 40104, trusted: true);
				ExpectConnectReachesEngine(door, "second", 40105, trusted: true);
			}
		}

		[Fact]
		public void TrustedPerAddressSlotIsReleasedWhenUpstreamIsUnreachable()
		{
			// A dead engine port: the header has already named the client
			// and taken its slot when the connect fails; the slot must
			// still come back - attempt after attempt reaches the connect
			// stage again instead of being refused at the door. While a
			// previous attempt's slot has not been released yet the door
			// refuses the next one; such a refusal is retried, and a slot
			// that never comes back fails the count below on timeout.
			var deadEngine = new EchoServer(); // only to reserve a port
			var deadPort = deadEngine.Port;
			deadEngine.Dispose();

			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, deadPort,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)", options))
			{
				var reachedTheEngine = 0;
				var deadline = DateTime.UtcNow.AddSeconds(15);
				while (reachedTheEngine < 3 && DateTime.UtcNow < deadline)
				{
					var client = Connect(door);
					try
					{
						var header = TestAddresses.V2(0x01, 0x11,
							TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"),
							40110, (ushort)((IPEndPoint)door.ListenEndPoint).Port);
						client.Send(header, SocketFlags.None);
						client.Send(Encoding.ASCII.GetBytes("x"), SocketFlags.None);
						WaitForClose(client);

						// The handler ran to the connect stage - and
						// released the slot afterwards: every "cannot reach
						// the engine" line is one connection that got past
						// the per-address cap.
						var reached = LogCount(door, "cannot reach the engine");
						if (reached > reachedTheEngine)
							reachedTheEngine = reached;
					}
					finally
					{
						client.Close();
					}
				}

				Assert.Equal(3, reachedTheEngine);
			}
		}

		[Fact]
		public void IPv6AddressesInTheSamePrefixShareThePerAddressCap()
		{
			// Default /64 keying: two claimed IPv6 sources in the same /64
			// share one bucket (one subscriber, one /64), so the second is
			// refused; a source outside the /64 passes.
			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.IPv6Any, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32", "::1/128" }), IsBanned, "loopback (tests)", options))
			{
				var first = ConnectV6(door);
				try
				{
					var firstHeader = TestAddresses.V2(0x01, 0x21,
						TestAddresses.V6Bytes("2001:db8::a"), TestAddresses.V6Bytes("2001:db8::ffff"), 40011,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					first.Send(firstHeader, SocketFlags.None);
					first.Send(Encoding.ASCII.GetBytes("one"), SocketFlags.None);
					WaitForPayload("one");

					var second = ConnectV6(door);
					try
					{
						var secondHeader = TestAddresses.V2(0x01, 0x21,
							TestAddresses.V6Bytes("2001:db8::b"), TestAddresses.V6Bytes("2001:db8::ffff"), 40012,
							(ushort)((IPEndPoint)door.ListenEndPoint).Port);
						second.Send(secondHeader, SocketFlags.None);

						Assert.True(WaitForClose(second));
					}
					finally
					{
						second.Close();
					}

					// A different /64 is a different bucket.
					var third = ConnectV6(door);
					try
					{
						var thirdHeader = TestAddresses.V2(0x01, 0x21,
							TestAddresses.V6Bytes("2001:db8:1::a"), TestAddresses.V6Bytes("2001:db8::ffff"), 40013,
							(ushort)((IPEndPoint)door.ListenEndPoint).Port);
						third.Send(thirdHeader, SocketFlags.None);
						third.Send(Encoding.ASCII.GetBytes("three"), SocketFlags.None);
						WaitForPayload("three");

						Assert.Equal(2, SeenEndpoints().Length);
					}
					finally
					{
						third.Close();
					}
				}
				finally
				{
					first.Close();
				}
			}
		}

		[Fact]
		public void IPv6PerAddressKeyingFollowsTheConfiguredPrefixLength()
		{
			// With the prefix length set to the full address, two addresses
			// in the same /64 no longer share a bucket.
			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1, MaxConnectionsPerIpV6PrefixBits = 128 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.IPv6Any, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32", "::1/128" }), IsBanned, "loopback (tests)", options))
			{
				var first = ConnectV6(door);
				try
				{
					var firstHeader = TestAddresses.V2(0x01, 0x21,
						TestAddresses.V6Bytes("2001:db8::a"), TestAddresses.V6Bytes("2001:db8::ffff"), 40014,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					first.Send(firstHeader, SocketFlags.None);
					first.Send(Encoding.ASCII.GetBytes("one"), SocketFlags.None);
					WaitForPayload("one");

					var second = ConnectV6(door);
					try
					{
						var secondHeader = TestAddresses.V2(0x01, 0x21,
							TestAddresses.V6Bytes("2001:db8::b"), TestAddresses.V6Bytes("2001:db8::ffff"), 40015,
							(ushort)((IPEndPoint)door.ListenEndPoint).Port);
						second.Send(secondHeader, SocketFlags.None);
						second.Send(Encoding.ASCII.GetBytes("two"), SocketFlags.None);
						WaitForPayload("two");

						Assert.Equal(2, SeenEndpoints().Length);
					}
					finally
					{
						second.Close();
					}
				}
				finally
				{
					first.Close();
				}
			}
		}

		[Fact]
		public void TotalTimeoutEndsTheRelayEvenWithTheIdleTimeoutDisabled()
		{
			// Idle timeout disabled, total deadline set: the deadline alone
			// must still end the relay - "no idle limit" must not also mean
			// "no limit at all".
			var options = new FrontDoorOptions { IdleTimeoutMs = 0, TotalTimeoutMs = 700 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)", options))
			{
				var client = Connect(door);
				try
				{
					var header = TestAddresses.V2(0x01, 0x11,
						TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40016,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					client.Send(header, SocketFlags.None);

					// Nothing more is sent, ever: the total deadline must
					// close both sides on its own.
					Assert.True(WaitForClose(client));
				}
				finally
				{
					client.Close();
				}
			}
		}

		[Fact]
		public void FailedUpstreamConnectClosesTheClientAndDoesNotLeakSockets()
		{
			// An engine port with nothing listening (the engine stops
			// listening while a game runs): every attempt must close the
			// client gracefully and dispose the upstream socket it opened -
			// no leaked file descriptor per failed join - and the door must
			// keep accepting.
			var deadEngine = new EchoServer(); // only to reserve a port
			var deadPort = deadEngine.Port;
			deadEngine.Dispose();

			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, deadPort,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)"))
			{
				var descriptorsBefore = OpenFileDescriptors();

				// Warm up the runtime's own per-process socket machinery
				// first (the asynchronous engine's epoll setup and the
				// thread infrastructure pay a small, bounded, one-off fd
				// cost); the loop below measures per-attempt leaks, so the
				// baseline must be taken after that cost.
				for (var warmup = 0; warmup < 4; warmup++)
				{
					var warmupClient = Connect(door);
					try
					{
						var header = TestAddresses.V2(0x01, 0x11,
							TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"),
							(ushort)(40016 + warmup), (ushort)((IPEndPoint)door.ListenEndPoint).Port);
						warmupClient.Send(header, SocketFlags.None);
						WaitForClose(warmupClient);
					}
					finally
					{
						warmupClient.Close();
					}
				}

				descriptorsBefore = OpenFileDescriptors();

				for (var i = 0; i < 16; i++)
				{
					var client = Connect(door);
					try
					{
						var header = TestAddresses.V2(0x01, 0x11,
							TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"),
							(ushort)(40020 + i), (ushort)((IPEndPoint)door.ListenEndPoint).Port);
						client.Send(header, SocketFlags.None);

						Assert.True(WaitForClose(client), $"attempt {i}: the client was not closed");
						Assert.Empty(SeenEndpoints()); // the engine was never contacted
					}
					finally
					{
						client.Close();
					}
				}

				// The door must still accept and its handler threads must
				// still be running (a crash or a wedged loop would show up
				// as a refused or hanging connect above; this re-checks the
				// door accepts a fresh connection afterwards).
				var probe = Connect(door);
				try
				{
					Assert.True(WaitForClose(probe));
				}
				finally
				{
					probe.Close();
				}

				// Every failed attempt disposed its upstream socket: the
				// process holds no extra descriptor per attempt (a small
				// tolerance for the test runner's own churn; a leaked
				// socket per attempt would be 16 beyond it). Linux only:
				// /proc is where descriptors are countable.
				var descriptorsAfter = OpenFileDescriptors();
				if (descriptorsBefore.HasValue && descriptorsAfter.HasValue)
					Assert.True(descriptorsAfter.Value <= descriptorsBefore.Value + 4,
						$"file descriptors leaked: {descriptorsBefore.Value} before, {descriptorsAfter.Value} after");
			}
		}

		static int? OpenFileDescriptors()
		{
			try
			{
				if (!System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.Linux))
					return null;

				return System.IO.Directory.GetFiles("/proc/self/fd").Length;
			}
			catch
			{
				return null;
			}
		}

		[Fact]
		public void DualModeListenerNormalisesIPv4Peers()
		{
			// An IPv6 wildcard listener with dual-mode sockets: an IPv4
			// client arrives as ::ffff:127.0.0.1, and every downstream
			// consumer (trust check, mapping, ban check, logs) must see the
			// dotted-quad form the ban lists use.
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.IPv6Any, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)"))
			{
				var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
				client.Connect(new IPEndPoint(IPAddress.Loopback, ((IPEndPoint)door.ListenEndPoint).Port));
				try
				{
					var header = TestAddresses.V2(0x01, 0x11,
						TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40009,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					client.Send(header, SocketFlags.None);
					client.Send(Encoding.ASCII.GetBytes("dual"), SocketFlags.None);

					WaitForPayload("dual");
					var upstreamPeer = LastSeenEndpoint();
					Assert.True(door.TryTake(upstreamPeer, out var real));
					Assert.Equal(TestAddresses.DocV4a, real.Address.ToString());
				}
				finally
				{
					client.Close();
				}
			}
		}

		[Fact]
		public void UntrustedDualModePeerGetsADottedFallbackAddress()
		{
			// The fallback for a v4 peer on a dual-mode listener must be the
			// plain IPv4 loopback, not ::ffff:127.0.0.1: otherwise the lobby
			// record and any ban made from it miss the ban lists.
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.IPv6Any, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new string[0]), IsBanned, "(none)"))
			{
				var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
				client.Connect(new IPEndPoint(IPAddress.Loopback, ((IPEndPoint)door.ListenEndPoint).Port));
				try
				{
					client.Send(Encoding.ASCII.GetBytes("raw"), SocketFlags.None);

					WaitForPayload("raw");
					var upstreamPeer = LastSeenEndpoint();
					Assert.True(door.TryTake(upstreamPeer, out var real));
					Assert.Equal(AddressFamily.InterNetwork, real.Address.AddressFamily);
					Assert.Equal("127.0.0.1", real.Address.ToString());
				}
				finally
				{
					client.Close();
				}
			}
		}

		// -- helpers ------------------------------------------------------------

		Socket Connect(FrontDoor door = null)
		{
			var target = door == null ? this.door : door;
			var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
			var endpoint = (IPEndPoint)target.ListenEndPoint;
			socket.Connect(new IPEndPoint(IPAddress.Loopback, endpoint.Port));
			return socket;
		}

		Socket ConnectV6(FrontDoor door)
		{
			var endpoint = (IPEndPoint)door.ListenEndPoint;
			var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
			socket.Connect(new IPEndPoint(IPAddress.IPv6Loopback, endpoint.Port));
			return socket;
		}

		IPEndPoint[] SeenEndpoints()
		{
			lock (upstream.SeenEndpoints)
				return upstream.SeenEndpoints.ToArray();
		}

		static int LogCount(FrontDoor door, string fragment)
		{
			var count = 0;
			foreach (var line in door.LogLines)
				if (line.Contains(fragment, StringComparison.Ordinal))
					count++;
			return count;
		}

		/// <summary>Connect, announce a claimed source when the peer is
		/// trusted, send a unique marker and wait until the marker reaches
		/// the engine, then close. While a previous connection's
		/// per-address slot has not been released yet - the release lands
		/// a moment after that connection's client socket closed - the
		/// door refuses this one; such a refusal is retried. A slot that
		/// never comes back fails on timeout: that is the leak under
		/// test.</summary>
		void ExpectConnectReachesEngine(FrontDoor door, string payload, ushort sourcePort, bool trusted)
		{
			var deadline = DateTime.UtcNow.AddSeconds(10);
			while (true)
			{
				var client = Connect(door);
				var relayed = false;
				try
				{
					try
					{
						if (trusted)
						{
							var header = TestAddresses.V2(0x01, 0x11,
								TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"),
								sourcePort, (ushort)((IPEndPoint)door.ListenEndPoint).Port);
							client.Send(header, SocketFlags.None);
						}

						client.Send(Encoding.ASCII.GetBytes(payload), SocketFlags.None);
					}
					catch (SocketException e)
						when (e.SocketErrorCode == SocketError.ConnectionReset
							|| e.SocketErrorCode == SocketError.ConnectionAborted)
					{
						// The door refused this one before we could speak.
					}

					// Wait until either the marker reaches the engine (the
					// slot was free) or the door closes us (refused: the
					// previous slot is still held).
					var buffer = new byte[64];
					var until = DateTime.UtcNow.AddSeconds(5);
					while (DateTime.UtcNow < until && !relayed)
					{
						lock (upstream.SeenPayloads)
							relayed = upstream.SeenPayloads.Contains(payload);
						if (relayed)
							break;

						try
						{
							client.ReceiveTimeout = 50;
							if (client.Receive(buffer, SocketFlags.None) == 0)
								break; // closed by the door: refused
						}
						catch (SocketException e)
						{
							// A reset or abort is a refusal; a receive
							// timeout just means the relay is live but
							// quiet - keep polling.
							if (e.SocketErrorCode == SocketError.ConnectionReset
								|| e.SocketErrorCode == SocketError.ConnectionAborted)
								break;
							if (e.SocketErrorCode != SocketError.TimedOut)
								throw;
						}
					}
				}
				finally
				{
					client.Close();
				}

				if (relayed)
					return;

				if (DateTime.UtcNow >= deadline)
					throw new TimeoutException(
						$"the per-address slot never came back: '{payload}' never reached the engine");
			}
		}

		IPEndPoint LastSeenEndpoint()
		{
			var deadline = DateTime.UtcNow.AddSeconds(5);
			while (DateTime.UtcNow < deadline)
			{
				var endpoints = SeenEndpoints();
				if (endpoints.Length > 0)
					return endpoints[endpoints.Length - 1];
				Thread.Sleep(20);
			}

			throw new TimeoutException("the engine never saw a connection");
		}

		void WaitForPayload(string expected)
		{
			var deadline = DateTime.UtcNow.AddSeconds(5);
			while (DateTime.UtcNow < deadline)
			{
				lock (upstream.SeenPayloads)
					if (upstream.SeenPayloads.Contains(expected))
						return;
				Thread.Sleep(20);
			}

			throw new TimeoutException($"the engine never received '{expected}'");
		}

		byte[] ReadSome(Socket socket)
		{
			var buffer = new byte[256];
			var n = socket.Receive(buffer, SocketFlags.None);
			return SubArray(buffer, n);
		}

		bool WaitForClose(Socket socket)
		{
			var deadline = DateTime.UtcNow.AddSeconds(5);
			var buffer = new byte[64];
			while (DateTime.UtcNow < deadline)
			{
				try
				{
					socket.ReceiveTimeout = 250;
					var n = socket.Receive(buffer, SocketFlags.None);
					if (n == 0)
						return true;
				}
				catch (SocketException e)
				{
					// A reset or abort means the door closed the connection.
					// A receive timeout is NOT a close: the door may still
					// be waiting for us to speak, so keep polling.
					if (e.SocketErrorCode == SocketError.ConnectionReset
						|| e.SocketErrorCode == SocketError.ConnectionAborted)
						return true;
				}
			}

			return false;
		}

		static byte[] SubArray(byte[] source, int length)
		{
			var result = new byte[length];
			Array.Copy(source, result, length);
			return result;
		}
	}
}
