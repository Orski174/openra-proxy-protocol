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
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace ProxyProtocol
{
	/// <summary>
	/// The front door for an OpenRA dedicated server behind a PROXY-protocol
	/// proxy. It owns the public port: for every accepted connection it
	/// decides whether the peer is trusted, parses the header only from
	/// trusted peers, applies the ban list, then connects to the engine's
	/// internal port and relays. The mapping from the upstream connection's
	/// local port to the real client address is published before any byte
	/// moves, so the server trait can stamp the lobby client record before
	/// the lobby first syncs.
	///
	/// Fail-closed behaviour:
	///  - a trusted peer whose header is garbage, truncated, oversized,
	///    unsupported or slow is disconnected and nothing is forwarded;
	///  - an untrusted peer is never parsed and carries its own address;
	///  - a banned address is disconnected without reaching the engine.
	/// </summary>
	public sealed class FrontDoor : IDisposable
	{
		readonly IPEndPoint listenEndPoint;
		readonly IPAddress upstreamAddress;
		readonly int upstreamPort;
		readonly CidrSet trusted;
		readonly ConcurrentDictionary<int, IPEndPoint> mappings = new();
		readonly List<string> logSink;

		Func<string, bool> isBanned;
		readonly object banLock = new object();
		TcpListener listener;
		Thread acceptThread;
		volatile bool running;

		FrontDoor(IPEndPoint listenEndPoint, IPAddress upstreamAddress, int upstreamPort, CidrSet trusted,
			Func<string, bool> isBanned, string trustedDescription)
		{
			this.listenEndPoint = listenEndPoint;
			this.upstreamAddress = upstreamAddress;
			this.upstreamPort = upstreamPort;
			this.trusted = trusted;
			this.isBanned = isBanned;
			this.trustedDescription = trustedDescription;
			logSink = new List<string>();
		}

		readonly string trustedDescription;

		/// <summary>The endpoint the public port is bound to (port 0 is
		/// resolved to the real port after Start).</summary>
		public IPEndPoint ListenEndPoint => (IPEndPoint)listener.LocalEndpoint;

		/// <summary>Log lines, most recent last. The host (the OpenRA
		/// server trait) forwards these into the server log; tests read
		/// them directly.</summary>
		public IReadOnlyList<string> LogLines
		{
			get
			{
				lock (logSink)
					return logSink.ToArray();
			}
		}

		/// <summary>Remove and return all log lines written so far. The
		/// host calls this to forward them into the server log.</summary>
		public string[] TakeLogLines()
		{
			string[] lines;
			lock (logSink)
			{
				lines = logSink.ToArray();
				logSink.Clear();
			}

			return lines;
		}

		void Log(string message)
		{
			var line = $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} realip: {message}";
			lock (logSink)
			{
				logSink.Add(line);
				if (logSink.Count > 256)
					logSink.RemoveRange(0, 64);
			}
		}

		/// <summary>
		/// Bind the public port and start accepting. <paramref name="upstreamAddress"/>
		/// is the engine's address (normally loopback) and <paramref name="upstreamPort"/>
		/// its listen port. <paramref name="isBanned"/> is called for every
		/// parsed client address, under whatever lock the host keeps its ban
		/// list consistent with.</summary>
		public static FrontDoor Start(IPEndPoint listenEndPoint, IPAddress upstreamAddress, int upstreamPort,
			CidrSet trusted, Func<string, bool> isBanned, string trustedDescription = null)
		{
			if (listenEndPoint == null)
				throw new ArgumentNullException(nameof(listenEndPoint));
			if (trusted == null)
				throw new ArgumentNullException(nameof(trusted));

			var door = new FrontDoor(listenEndPoint, upstreamAddress, upstreamPort, trusted, isBanned,
				trustedDescription ?? $"{trusted.Count} entries");
			door.Start();
			return door;
		}

		void Start()
		{
			listener = new TcpListener(listenEndPoint);

			// Accept IPv4 and IPv6 peers on the same port when the listen
			// endpoint is an IPv6 wildcard; an IPv4-bound listener stays IPv4.
			try
			{
				listener.Server.DualMode = listenEndPoint.Address.AddressFamily == AddressFamily.InterNetworkV6;
			}
			catch (SocketException)
			{
				// A platform without dual-mode sockets: whatever the endpoint allows.
			}
			catch (NotSupportedException)
			{
				// The socket cannot be switched: use it as bound.
			}

			listener.Start();
			running = true;

			Log($"front door listening on {listenEndPoint}, forwarding to {upstreamAddress}:{upstreamPort}, " +
				$"trusted CIDRs: {(trusted.Count == 0 ? "(none: every peer passes through unparsed)" : trustedDescription)}");

			acceptThread = new Thread(AcceptLoop) { IsBackground = true, Name = "openra-realip-accept" };
			acceptThread.Start();
		}

		void AcceptLoop()
		{
			while (running)
			{
				TcpClient client;
				try
				{
					client = listener.AcceptTcpClient();
				}
				catch (SocketException e)
				{
					if (running)
						Log($"accept failed: {e.Message}");
					Thread.Sleep(250);
					continue;
				}
				catch (ObjectDisposedException)
				{
					break;
				}

				// One thread per connection: a game server has a handful of
				// players, and blocking reads keep the PROXY parsing simple
				// and off the engine's single event thread.
				var thread = new Thread(() =>
				{
					try
					{
						Handle(client);
					}
					catch (Exception e)
					{
						Log($"connection handler error: {e.Message}");
						try { client.Close(); }
						catch { /* already closed */ }
					}
				})
				{ IsBackground = true, Name = "openra-realip-conn" };
				thread.Start();
			}
		}

		void Handle(TcpClient client)
		{
			client.NoDelay = true;
			var peer = (IPEndPoint)client.Client.RemoteEndPoint;

			IPEndPoint real;
			try
			{
				if (trusted.Contains(peer.Address))
				{
					ProxyHeader header;
					try
					{
						header = ProxyHeaderReader.Read(client.Client, peer);
					}
					catch (ProxyProtocolException e)
					{
						// A trusted peer must send a usable header. Fail closed.
						Log($"trusted peer {peer} failed the PROXY header: {e.Message}; closing");
						Close(client);
						return;
					}

					real = header.Source;
					Log($"PROXY v{(int)header.Version} from {peer} says the client is {real}");
				}
				else
				{
					// Never parse an untrusted peer: its bytes flow to the
					// engine untouched, and its real address is its own.
					real = peer;
					Log($"untrusted peer {peer} passes through unparsed");
				}
			}
			catch (Exception e)
			{
				Log($"error handling {peer}: {e.Message}");
				Close(client);
				return;
			}

			// Ban check, under the host's lock (the OpenRA lobby lock).
			Func<string, bool> banned;
			lock (banLock)
				banned = isBanned;
			if (banned != null && banned(real.Address.ToString()))
			{
				Log($"{real} is banned; closing before the engine sees it");
				Close(client);
				return;
			}

			TcpClient upstream;
			try
			{
				upstream = new TcpClient();
				upstream.Connect(upstreamAddress, upstreamPort);
			}
			catch (Exception e)
			{
				// The engine stops listening while a game runs; the player
				// sees the same thing they would today.
				Log($"cannot reach the engine at {upstreamAddress}:{upstreamPort} for {real}: {e.Message}; closing");
				Close(client);
				return;
			}

			upstream.NoDelay = true;

			// The engine sees the upstream connection's local endpoint as the
			// client endpoint, so key the mapping on that port. Record it
			// before any byte moves so the trait can stamp the lobby record
			// before the lobby first syncs.
			var localPort = ((IPEndPoint)upstream.Client.LocalEndPoint).Port;
			mappings[localPort] = real;

			Relay(client.Client, upstream.Client);

			// If the trait never consumed the mapping (the client never got
			// as far as joining), drop it so the table cannot leak.
			mappings.TryRemove(localPort, out _);
		}

		void Relay(Socket client, Socket upstream)
		{
			var clientToUpstreamDone = new ManualResetEvent(false);
			var upstreamToClientDone = new ManualResetEvent(false);

			ThreadPool.QueueUserWorkItem(_ => Copy(client, upstream, clientToUpstreamDone));
			ThreadPool.QueueUserWorkItem(_ => Copy(upstream, client, upstreamToClientDone));

			// Both directions end together: wait for both copy loops, then
			// close both sockets as a unit.
			WaitHandle.WaitAll(new WaitHandle[] { clientToUpstreamDone, upstreamToClientDone });
			Close(client);
			Close(upstream);
			clientToUpstreamDone.Dispose();
			upstreamToClientDone.Dispose();
		}

		static void Copy(Socket from, Socket to, ManualResetEvent done)
		{
			try
			{
				var buffer = new byte[65536];
				while (true)
				{
					var n = from.Receive(buffer, SocketFlags.None);
					if (n == 0)
						break;

					var sent = 0;
					while (sent < n)
						sent += to.Send(buffer, sent, n - sent, SocketFlags.None);
				}
			}
			catch { /* a reset or timeout ends the relay; the other side learns via the close */ }
			finally
			{
				done.Set();
			}
		}

		static void Close(Socket socket)
		{
			try
			{
				socket.Shutdown(SocketShutdown.Both);
			}
			catch { /* already dead */ }

			try
			{
				socket.Close();
			}
			catch { /* already dead */ }
		}

		static void Close(TcpClient client)
		{
			try
			{
				client.Close();
			}
			catch { /* already dead */ }
		}

		/// <summary>
		/// Take the real address recorded for an upstream local port.
		/// Returns false when nothing was recorded: from the host's point of
		/// view that is a bug (every accepted connection is mapped before a
		/// byte is forwarded), and the client should be kicked.</summary>
		public bool TryTake(int upstreamLocalPort, out IPEndPoint real)
		{
			return mappings.TryRemove(upstreamLocalPort, out real);
		}

		/// <summary>Replace the ban predicate (e.g. for a new game with a
		/// fresh server instance and temp-ban list).</summary>
		public void SetBanChecker(Func<string, bool> isBanned)
		{
			lock (banLock)
				this.isBanned = isBanned;
		}

		public void Dispose()
		{
			running = false;
			try { listener?.Stop(); }
			catch { /* already stopped */ }
		}
	}
}
