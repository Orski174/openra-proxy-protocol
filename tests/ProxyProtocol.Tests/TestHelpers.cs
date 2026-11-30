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

namespace ProxyProtocol.Tests
{
	public static class TestAddresses
	{
		// RFC 5737 / RFC 3849 documentation ranges, safe for examples.
		public const string DocV4a = "203.0.113.10";
		public const string DocV4b = "203.0.113.11";
		public const string DocV4c = "192.0.2.15";
		public const string DocV6 = "2001:db8::1";

		public static readonly IPAddress DocV4aIp = IPAddress.Parse(DocV4a);
		public static readonly IPAddress DocV4bIp = IPAddress.Parse(DocV4b);

		/// <summary>Build a PROXY v1 header line.</summary>
		public static string V1(string protocol, string source, string destination, int sourcePort, int destinationPort)
		{
			return $"PROXY {protocol} {source} {destination} {sourcePort} {destinationPort}\r\n";
		}

		/// <summary>Build a PROXY v2 header for TCP4 or TCP6.</summary>
		public static byte[] V2(byte command, byte family, byte[] source, byte[] destination,
			ushort sourcePort, ushort destinationPort)
		{
			var body = new byte[source.Length + destination.Length + 4];
			Array.Copy(source, 0, body, 0, source.Length);
			Array.Copy(destination, 0, body, source.Length, destination.Length);
			body[source.Length + destination.Length] = (byte)(sourcePort >> 8);
			body[source.Length + destination.Length + 1] = (byte)sourcePort;
			body[source.Length + destination.Length + 2] = (byte)(destinationPort >> 8);
			body[source.Length + destination.Length + 3] = (byte)destinationPort;

			return V2Header(command, family, body);
		}

		public static byte[] V2Header(byte command, byte family, byte[] body)
		{
			var header = new byte[16 + body.Length];
			header[0] = 0x0D; header[1] = 0x0A; header[2] = 0x0D; header[3] = 0x0A;
			header[4] = 0x00; header[5] = 0x0D; header[6] = 0x0A; header[7] = 0x51;
			header[8] = 0x55; header[9] = 0x49; header[10] = 0x54; header[11] = 0x0A;
			header[12] = (byte)((2 << 4) | command);
			header[13] = family;
			header[14] = (byte)(body.Length >> 8);
			header[15] = (byte)(body.Length & 0xFF);
			Array.Copy(body, 0, header, 16, body.Length);
			return header;
		}

		public static byte[] V2Local()
		{
			return V2Header(0x00, 0x00, new byte[0]);
		}

		public static byte[] V4Bytes(string address)
		{
			return IPAddress.Parse(address).GetAddressBytes();
		}

		public static byte[] V6Bytes(string address)
		{
			return IPAddress.Parse(address).GetAddressBytes();
		}
	}

	/// <summary>A TCP server on loopback used as the "upstream" in front-door
	/// tests. It echoes everything back and records the remote endpoints and
	/// payload of what it saw.</summary>
	public sealed class EchoServer : IDisposable
	{
		public readonly List<string> SeenPayloads = new List<string>();
		public readonly List<IPEndPoint> SeenEndpoints = new List<IPEndPoint>();

		readonly TcpListener listener;
		readonly List<TcpClient> accepted = new List<TcpClient>();

		public EchoServer()
		{
			listener = new TcpListener(IPAddress.Loopback, 0);
			listener.Start();
			var t = new System.Threading.Thread(AcceptLoop) { IsBackground = true };
			t.Start();
		}

		public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

		void AcceptLoop()
		{
			while (true)
			{
				TcpClient client;
				try
				{
					client = listener.AcceptTcpClient();
				}
				catch
				{
					break;
				}

				// One reader per connection: the engine accepts concurrently,
				// and the front-door tests relay several connections at once.
				var reader = new System.Threading.Thread(() => Serve(client)) { IsBackground = true };
				reader.Start();
			}
		}

		void Serve(TcpClient client)
		{
			lock (accepted)
				accepted.Add(client);

			client.NoDelay = true;
			lock (SeenEndpoints)
				SeenEndpoints.Add((IPEndPoint)client.Client.RemoteEndPoint);

			var buffer = new byte[65536];
			try
			{
				while (true)
				{
					var n = client.Client.Receive(buffer, System.Net.Sockets.SocketFlags.None);
					if (n == 0)
						break;

					var payload = System.Text.Encoding.ASCII.GetString(buffer, 0, n);
					lock (SeenPayloads)
						SeenPayloads.Add(payload);
					var sent = 0;
					while (sent < n)
						sent += client.Client.Send(buffer, sent, n - sent, System.Net.Sockets.SocketFlags.None);
				}
			}
			catch
			{
				// closed
			}

			try { client.Close(); }
			catch { /* closed */ }
		}

		public void Dispose()
		{
			try { listener.Stop(); }
			catch { /* stopped */ }
		}
	}

	/// <summary>A TCP server on loopback that closes every connection it
	/// accepts: it stands in for an engine that has kicked or banned the
	/// player, so tests can check that the door ends the relay for the
	/// client as well.</summary>
	public sealed class ClosingServer : IDisposable
	{
		readonly TcpListener listener;
		readonly List<TcpClient> accepted = new List<TcpClient>();

		public ClosingServer()
		{
			listener = new TcpListener(IPAddress.Loopback, 0);
			listener.Start();
			var t = new System.Threading.Thread(AcceptLoop) { IsBackground = true };
			t.Start();
		}

		public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

		public int SeenConnections
		{
			get
			{
				lock (accepted)
					return accepted.Count;
			}
		}

		void AcceptLoop()
		{
			while (true)
			{
				TcpClient client;
				try
				{
					client = listener.AcceptTcpClient();
				}
				catch
				{
					break;
				}

				lock (accepted)
					accepted.Add(client);

				// Close immediately, like an engine that kicked the player.
				try { client.Close(); }
				catch { /* closed */ }
			}
		}

		public void Dispose()
		{
			try { listener.Stop(); }
			catch { /* stopped */ }
		}
	}
}
