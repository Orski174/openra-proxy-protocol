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
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace ProxyProtocol.Tests
{
	/// <summary>
	/// Tests for the PROXY header reader. Addresses are loopback or the
	/// RFC 5737/3849 documentation ranges only.
	/// </summary>
	public class ProxyHeaderReaderTests
	{
		/// <summary>Open a loopback socket pair. The accepted (server-side)
		/// socket is the one the reader reads from; the test drives it from
		/// the client side.</summary>
		static (Socket serverSocket, Socket clientSocket, IPEndPoint peer) ConnectPair()
		{
			var listener = new TcpListener(IPAddress.Loopback, 0);
			listener.Start();
			var client = new TcpClient();
			var connect = client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
			var server = listener.AcceptSocket();
			connect.Wait();
			var peer = (IPEndPoint)server.RemoteEndPoint;
			return (server, client.Client, peer);
		}

		static void Send(Socket socket, byte[] bytes)
		{
			socket.Send(bytes, SocketFlags.None);
		}

		static void Send(Socket socket, string text)
		{
			socket.Send(Encoding.ASCII.GetBytes(text), SocketFlags.None);
		}

		static ProxyHeader Read(Socket server, IPEndPoint peer, int timeoutMs = ProxyHeaderReader.DefaultTimeoutMs)
		{
			return ProxyHeaderReader.Read(server, peer, timeoutMs);
		}

		[Fact]
		public void V1Tcp4HeaderParsesSourceAndPort()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V1("TCP4", TestAddresses.DocV4a, "198.51.100.7", 5632, 1234));
				var header = task.Result;
				Assert.Equal(ProxyProtocolVersion.V1, header.Version);
				Assert.Equal(TestAddresses.DocV4a, header.Source.Address.ToString());
				Assert.Equal(5632, header.Source.Port);
			}
		}

		[Fact]
		public void V1Tcp6HeaderParsesSource()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V1("TCP6", TestAddresses.DocV6, "2001:db8::2", 7777, 1234));
				var header = task.Result;
				Assert.Equal(ProxyProtocolVersion.V1, header.Version);
				Assert.Equal(TestAddresses.DocV6, header.Source.Address.ToString());
				Assert.Equal(7777, header.Source.Port);
			}
		}

		[Fact]
		public void V1UnknownUsesPeerAddress()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, "PROXY UNKNOWN\r\n");
				var header = task.Result;
				Assert.Equal(peer, header.Source);
				Assert.Equal(ProxyHeaderKind.UnknownAddress, header.Kind);
			}
		}

		[Fact]
		public void V1LineShorterThanTwelveBytesFailsClosedOnClose()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				// A valid v1 line is always longer than the 12-byte read-ahead,
				// so a short one can only end when the peer stops sending:
				// that must fail closed, not wait forever.
				Send(client, "PROXY X\r\n");
				client.Shutdown(SocketShutdown.Send);
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void V2Tcp4HeaderParsesSourceAndPort()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V2(0x01, 0x11,
					TestAddresses.V4Bytes(TestAddresses.DocV4b), TestAddresses.V4Bytes("198.51.100.7"), 4444, 1234));
				var header = task.Result;
				Assert.Equal(ProxyProtocolVersion.V2, header.Version);
				Assert.Equal(TestAddresses.DocV4b, header.Source.Address.ToString());
				Assert.Equal(4444, header.Source.Port);
			}
		}

		[Fact]
		public void V2Tcp6HeaderParsesSourceAndPort()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V2(0x01, 0x21,
					TestAddresses.V6Bytes(TestAddresses.DocV6), TestAddresses.V6Bytes("2001:db8::2"), 5555, 1234));
				var header = task.Result;
				Assert.Equal(TestAddresses.DocV6, header.Source.Address.ToString());
				Assert.Equal(5555, header.Source.Port);
			}
		}

		[Fact]
		public void V2Tcp6MappedSourceIsMappedToIpv4()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V2(0x01, 0x21,
					TestAddresses.V6Bytes("::ffff:203.0.113.99"), TestAddresses.V6Bytes("2001:db8::2"), 6666, 1234));
				var header = task.Result;
				Assert.Equal(AddressFamily.InterNetwork, header.Source.Address.AddressFamily);
				Assert.Equal("203.0.113.99", header.Source.Address.ToString());
			}
		}

		[Fact]
		public void V2LocalUsesPeerAddress()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V2Local());
				var header = task.Result;
				Assert.Equal(peer, header.Source);
				Assert.Equal(ProxyHeaderKind.Local, header.Kind);
			}
		}

		[Fact]
		public void V2UnspecFamilyUsesPeerAddress()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V2(0x01, 0x00, new byte[0], new byte[0], 0, 0));
				var header = task.Result;
				Assert.Equal(peer, header.Source);
				Assert.Equal(ProxyHeaderKind.UnknownAddress, header.Kind);
			}
		}

		[Fact]
		public void ReaderLeavesFollowingBytesForTheConnection()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V1("TCP4", TestAddresses.DocV4a, "198.51.100.7", 1, 2) + "GAME-DATA");
				var header = task.Result;
				Assert.Equal(TestAddresses.DocV4a, header.Source.Address.ToString());

				// The bytes after the header are still there for the caller.
				var buffer = new byte[9];
				Assert.Equal(9, ReceiveExactly(server, buffer));
				Assert.Equal("GAME-DATA", Encoding.ASCII.GetString(buffer));
			}
		}

		[Fact]
		public void V2HeaderWithOversizedLengthIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V2Header(0x01, 0x11, new byte[500]));
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void V1HeaderLongerThanTheLimitIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				// A v1 line with no CRLF and no end in sight, past 107 bytes.
				Send(client, "PROXY TCP4 203.0.113.10 198.51.100.7 1 2 " + new string('x', 120));
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void TruncatedV1HeaderIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, "PROXY TCP4 203.0.113.10 198.51.100.7 1"); // no CRLF
				client.Shutdown(SocketShutdown.Send);
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void TruncatedV2HeaderIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				var header = TestAddresses.V2(0x01, 0x11,
					TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 1, 2);
				client.Send(header, 0, 10, SocketFlags.None); // signature only
				client.Shutdown(SocketShutdown.Send);
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void SlowLorisHeaderTimesOut()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer, timeoutMs: 400));
				Send(client, "PROXY TCP4 203.0.113.10 198.51.100.7 1 2\r"); // one byte short
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void OverallBudgetAppliesToTheWholeHeaderNotEachRead()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer, timeoutMs: 1000));
				// Drip the header slowly. Every individual gap is well inside
				// the budget, so a fresh timeout per Receive would let it
				// through; the whole-header budget must fail closed long
				// before the header is complete.
				Send(client, "PROXY TCP4 203.0.113.");
				Thread.Sleep(400);
				Send(client, "10 198.51.100.7");
				Thread.Sleep(400);
				Send(client, " 1 2\r");
				Thread.Sleep(400);
				Send(client, "\n");
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void GarbageHeaderIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, "GARBAGE\r\nGARBAGE\r\n");
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void V1FamilyMismatchIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				// TCP4 with an IPv6 source address.
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V1("TCP4", TestAddresses.DocV6, "198.51.100.7", 1, 2));
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void V2UnsupportedFamilyIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				// UDP4 (0x12) with command PROXY: not an address we can use.
				var task = Task.Run(() => Read(server, peer));
				Send(client, TestAddresses.V2(0x01, 0x12, TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 1, 2));
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void V2WrongVersionIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				var header = TestAddresses.V2(0x01, 0x11,
					TestAddresses.V4Bytes(TestAddresses.DocV4a), TestAddresses.V4Bytes("198.51.100.7"), 1, 2);
				header[12] = (byte)((1 << 4) | 0x01); // version 1 inside a v2 signature
				Send(client, header);
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		[Fact]
		public void ClosedConnectionDuringHeaderIsRejected()
		{
			var (server, client, peer) = ConnectPair();
			using (server)
			using (client)
			{
				var task = Task.Run(() => Read(server, peer));
				Send(client, "PROX");
				client.Shutdown(SocketShutdown.Send);
				Assert.Throws<ProxyProtocolException>(() => task.GetAwaiter().GetResult());
			}
		}

		static int ReceiveExactly(Socket socket, byte[] buffer)
		{
			var received = 0;
			while (received < buffer.Length)
			{
				var n = socket.Receive(buffer, received, buffer.Length - received, SocketFlags.None);
				if (n == 0)
					break;
				received += n;
			}

			return received;
		}
	}
}
