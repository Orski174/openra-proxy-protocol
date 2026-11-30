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
		public void ConnectionOverThePerAddressCapIsRefusedGracefully()
		{
			var options = new FrontDoorOptions { MaxConnectionsPerIp = 1 };
			using (var door = FrontDoor.Start(
				new IPEndPoint(IPAddress.Loopback, 0), IPAddress.Loopback, upstream.Port,
				new CidrSet(new[] { "127.0.0.1/32" }), IsBanned, "127.0.0.1/32 (tests)", options))
			{
				var first = Connect(door);
				try
				{
					var header = TestAddresses.V2(0x01, 0x11,
						TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 40008,
						(ushort)((IPEndPoint)door.ListenEndPoint).Port);
					first.Send(header, SocketFlags.None);
					first.Send(Encoding.ASCII.GetBytes("one"), SocketFlags.None);
					WaitForPayload("one");

					// Same loopback address, same per-address cap.
					var second = Connect(door);
					try
					{
						Assert.True(WaitForClose(second));
						Assert.Equal(1, SeenEndpoints().Length);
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

		IPEndPoint[] SeenEndpoints()
		{
			lock (upstream.SeenEndpoints)
				return upstream.SeenEndpoints.ToArray();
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
