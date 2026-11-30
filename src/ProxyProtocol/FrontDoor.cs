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
	/// local endpoint to the real client address is published before any
	/// byte moves, so the server trait can stamp the lobby client record
	/// before the lobby first syncs.
	///
	/// Fail-closed behaviour:
	///  - a trusted peer whose header is garbage, truncated, oversized,
	///    unsupported or slow is disconnected and nothing is forwarded;
	///  - a trusted peer whose header carries no usable client address
	///    (v2 LOCAL health checks, v1 UNKNOWN, v2 UNSPEC) is disconnected:
	///    a fallback address must never be forwarded, stamped into a lobby
	///    record or end up in a ban list;
	///  - an untrusted peer is never parsed and carries its own address;
	///  - a banned address is disconnected without reaching the engine.
	///
	/// Resource behaviour (see <see cref="FrontDoorOptions"/>):
	///  - a cap on concurrent connections, globally and per client address;
	///    anything over a cap is refused gracefully at the door;
	///  - a connect timeout to the engine and an overall deadline for the
	///    header handshake;
	///  - idle and (optionally) total timeouts on the relay;
	///  - when either relay direction ends, both sockets are closed
	///    together, so a kicked or half-dead peer cannot hold its thread,
	///    buffers and file descriptors indefinitely.
	/// </summary>
	public sealed class FrontDoor : IDisposable
	{
		readonly IPEndPoint listenEndPoint;
		readonly IPAddress upstreamAddress;
		readonly int upstreamPort;
		readonly CidrSet trusted;
		readonly FrontDoorOptions options;
		readonly ConcurrentDictionary<IPEndPoint, IPEndPoint> mappings = new();
		readonly List<string> logSink;

		readonly object connectionLock = new object();
		readonly Dictionary<string, int> connectionsPerIp = new Dictionary<string, int>();
		int activeConnections;

		Func<string, bool> isBanned;
		readonly object banLock = new object();
		TcpListener listener;
		Thread acceptThread;
		volatile bool running;

		FrontDoor(IPEndPoint listenEndPoint, IPAddress upstreamAddress, int upstreamPort, CidrSet trusted,
			Func<string, bool> isBanned, string trustedDescription, FrontDoorOptions options)
		{
			this.listenEndPoint = listenEndPoint;
			this.upstreamAddress = upstreamAddress;
			this.upstreamPort = upstreamPort;
			this.trusted = trusted;
			this.isBanned = isBanned;
			this.options = options ?? new FrontDoorOptions();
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
			CidrSet trusted, Func<string, bool> isBanned, string trustedDescription = null,
			FrontDoorOptions options = null)
		{
			if (listenEndPoint == null)
				throw new ArgumentNullException(nameof(listenEndPoint));
			if (trusted == null)
				throw new ArgumentNullException(nameof(trusted));

			var resolved = options ?? new FrontDoorOptions();
			resolved.Validate();

			var door = new FrontDoor(listenEndPoint, upstreamAddress, upstreamPort, trusted, isBanned,
				trustedDescription ?? $"{trusted.Count} entries", resolved);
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
				$"trusted CIDRs: {(trusted.Count == 0 ? "(none: every peer passes through unparsed)" : trustedDescription)}, " +
				$"limits: {options.MaxConnections} connections " +
				$"{(options.MaxConnectionsPerIp > 0 ? $"({options.MaxConnectionsPerIp} per address)" : "(per address: unlimited)")}");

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
					{
						Log($"accept failed: {e.Message}");
						Thread.Sleep(250);
					}

					continue;
				}
				catch (ObjectDisposedException)
				{
					break;
				}
				catch (InvalidOperationException)
				{
					// The listener was stopped while we were accepting
					// (a Dispose race): shut down quietly, never crash.
					break;
				}

				IPEndPoint peer;
				try
				{
					peer = Normalize((IPEndPoint)client.Client.RemoteEndPoint);
				}
				catch (Exception e)
				{
					// The socket died between the accept and here: drop it
					// and go on accepting, never crash the loop.
					Log($"cannot read the peer endpoint: {e.Message}; closing");
					Close(client);
					continue;
				}

				// Reserve the slot here, on the accept thread, so the cap is
				// exact: a connection beyond it is refused gracefully and
				// never reaches the engine or a handler thread.
				if (!ReserveSlot(peer))
				{
					Close(client);
					continue;
				}

				// One thread per connection: a game server has a handful of
				// players, and blocking reads keep the PROXY parsing simple
				// and off the engine's single event thread.
				var thread = new Thread(() =>
				{
					try
					{
						Handle(client, peer);
					}
					catch (Exception e)
					{
						Log($"connection handler error: {e.Message}");
						try { client.Close(); }
						catch { /* already closed */ }
					}
				})
				{ IsBackground = true, Name = "openra-realip-conn" };

				try
				{
					thread.Start();
				}
				catch (Exception e)
				{
					// Thread creation can fail under thread or pid limits.
					// Refuse this one connection instead of letting the
					// exception kill the accept thread - and with it the
					// whole server process.
					Log($"cannot start a handler for {peer}: {e.Message}; closing");
					ReleaseSlot(peer);
					Close(client);
				}
			}
		}

		/// <summary>Account one connection against the global and
		/// per-address caps. False means: refuse it gracefully.</summary>
		bool ReserveSlot(IPEndPoint peer)
		{
			var key = peer.Address.ToString();
			lock (connectionLock)
			{
				if (activeConnections >= options.MaxConnections)
				{
					Log($"connection limit of {options.MaxConnections} reached; refusing {peer}");
					return false;
				}

				int perIp;
				connectionsPerIp.TryGetValue(key, out perIp);
				if (options.MaxConnectionsPerIp > 0 && perIp >= options.MaxConnectionsPerIp)
				{
					Log($"connection limit of {options.MaxConnectionsPerIp} per address reached for {key}; refusing {peer}");
					return false;
				}

				connectionsPerIp[key] = perIp + 1;
				activeConnections++;
				return true;
			}
		}

		void ReleaseSlot(IPEndPoint peer)
		{
			var key = peer.Address.ToString();
			lock (connectionLock)
			{
				int perIp;
				if (connectionsPerIp.TryGetValue(key, out perIp))
				{
					if (perIp <= 1)
						connectionsPerIp.Remove(key);
					else
						connectionsPerIp[key] = perIp - 1;
				}

				activeConnections--;
			}
		}

		void Handle(TcpClient client, IPEndPoint peer)
		{
			try
			{
				HandleConnection(client, peer);
			}
			finally
			{
				ReleaseSlot(peer);
			}
		}

		void HandleConnection(TcpClient client, IPEndPoint peer)
		{
			client.NoDelay = true;

			IPEndPoint real;
			try
			{
				if (trusted.Contains(peer.Address))
				{
					ProxyHeader header;
					try
					{
						header = ProxyHeaderReader.Read(client.Client, peer, options.HandshakeTimeoutMs);
					}
					catch (ProxyProtocolException e)
					{
						// A trusted peer must send a usable header. Fail closed.
						Log($"trusted peer {peer} failed the PROXY header: {e.Message}; closing");
						Close(client);
						return;
					}

					// A header without a usable client address is not a
					// forwarding request. Close it here: a fallback address
					// (the proxy's own) must never be forwarded, stamped
					// into a lobby record, or end up in a ban list.
					if (header.Kind == ProxyHeaderKind.Local)
					{
						Log($"PROXY LOCAL health check from {peer}; closed without forwarding");
						Close(client);
						return;
					}

					if (header.Kind == ProxyHeaderKind.UnknownAddress)
					{
						Log($"trusted peer {peer} sent a header with no usable client address; closing");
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

				// A connect without a timeout can hang the handler thread on
				// a black-holed route; bound it like every other phase.
				var connect = upstream.ConnectAsync(upstreamAddress, upstreamPort);
				if (!connect.Wait(options.ConnectTimeoutMs))
				{
					Log($"the engine at {upstreamAddress}:{upstreamPort} did not accept within {options.ConnectTimeoutMs} ms for {real}; closing");
					Close(upstream);
					Close(client);
					return;
				}
			}
			catch (AggregateException e)
			{
				// The engine stops listening while a game runs; the player
				// sees the same thing they would today.
				Log($"cannot reach the engine at {upstreamAddress}:{upstreamPort} for {real}: {e.InnerException?.Message}; closing");
				Close(client);
				return;
			}
			catch (Exception e)
			{
				Log($"cannot reach the engine at {upstreamAddress}:{upstreamPort} for {real}: {e.Message}; closing");
				Close(client);
				return;
			}

			upstream.NoDelay = true;

			// The engine sees the upstream connection's local endpoint as the
			// client endpoint, so key the mapping on that full endpoint -
			// address and port, not the port alone: a connection that did
			// not come from the front door's own outbound socket must never
			// be able to claim another player's address by port collision.
			// Record it before any byte moves so the trait can stamp the
			// lobby record before the lobby first syncs.
			var local = Normalize((IPEndPoint)upstream.Client.LocalEndPoint);
			mappings[local] = real;

			Relay(client.Client, upstream.Client);

			// If the trait never consumed the mapping (the client never got
			// as far as joining), drop it so the table cannot leak - but
			// only if it is still ours: a newer connection may already have
			// reused the (now closed) loopback port, and its fresh mapping
			// must survive.
			RemoveMappingIfOurs(local, real);
		}

		void Relay(Socket client, Socket upstream)
		{
			using (var done = new ManualResetEvent(false))
			{
				ThreadPool.QueueUserWorkItem(_ => Copy(client, upstream, done));
				ThreadPool.QueueUserWorkItem(_ => Copy(upstream, client, done));

				// The relay is one unit: when either direction ends (EOF,
				// error or a timeout), both sockets are closed together.
				// OpenRA never half-closes, so waiting for the second
				// direction would only hold a thread, buffers and file
				// descriptors for a peer that is never coming back.
				done.WaitOne();
			}

			Close(client);
			Close(upstream);
		}

		void Copy(Socket from, Socket to, ManualResetEvent done)
		{
			try
			{
				var idleTimeoutMs = options.IdleTimeoutMs;
				var totalTimeoutMs = options.TotalTimeoutMs;
				var deadline = totalTimeoutMs > 0 ? DateTime.UtcNow.AddMilliseconds(totalTimeoutMs) : (DateTime?)null;
				var buffer = new byte[65536];

				while (true)
				{
					// A silent peer must not hold the handler thread, the
					// buffers and the file descriptors forever; the total
					// timeout (when set) bounds the connection's lifetime.
					if (idleTimeoutMs > 0)
					{
						var budget = idleTimeoutMs;
						if (deadline.HasValue)
						{
							var remaining = (int)(deadline.Value - DateTime.UtcNow).TotalMilliseconds;
							if (remaining <= 0)
								break;

							budget = Math.Min(budget, remaining);
						}

						try { from.ReceiveTimeout = Math.Max(1, budget); }
						catch { /* the socket may already be closed */ }
					}

					var n = from.Receive(buffer, SocketFlags.None);
					if (n == 0)
					{
						// One direction finished: pass the end on so the
						// other peer sees a clean close with everything
						// still buffered, instead of waiting for data that
						// will never come.
						try { to.Shutdown(SocketShutdown.Send); }
						catch { /* already dead */ }
						break;
					}

					var sent = 0;
					while (sent < n)
						sent += to.Send(buffer, sent, n - sent, SocketFlags.None);
				}
			}
			catch { /* a reset, timeout or close ends the relay as a unit */ }
			finally
			{
				// The relay may already have ended and disposed the event
				// after the other direction finished; that is not an error.
				try { done.Set(); }
				catch (ObjectDisposedException) { }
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
		/// Take the real address recorded for an upstream local endpoint.
		/// Returns false when nothing was recorded: from the host's point of
		/// view that is a bug (every accepted connection is mapped before a
		/// byte is forwarded), and the client should be kicked.</summary>
		public bool TryTake(IPEndPoint upstreamLocal, out IPEndPoint real)
		{
			if (upstreamLocal == null)
			{
				real = null;
				return false;
			}

			return mappings.TryRemove(Normalize(upstreamLocal), out real);
		}

		/// <summary>Is the address in the trust set (allowed to send a
		/// PROXY header)? The host re-checks this before stamping an
		/// address into a lobby record.</summary>
		public bool IsTrusted(IPAddress address)
		{
			return trusted.Contains(address);
		}

		/// <summary>Replace the ban predicate (e.g. for a new game with a
		/// fresh server instance and temp-ban list).</summary>
		public void SetBanChecker(Func<string, bool> isBanned)
		{
			lock (banLock)
				this.isBanned = isBanned;
		}

		void RemoveMappingIfOurs(IPEndPoint local, IPEndPoint real)
		{
			// Conditional remove by key *and* value: if a newer connection
			// has already replaced the entry for a reused port, its mapping
			// must survive this handler's cleanup.
			((ICollection<KeyValuePair<IPEndPoint, IPEndPoint>>)mappings)
				.Remove(new KeyValuePair<IPEndPoint, IPEndPoint>(local, real));
		}

		/// <summary>Normalise an IPv4-mapped IPv6 endpoint (a dual-mode
		/// listener reports IPv4 peers as ::ffff:a.b.c.d) to plain IPv4, so
		/// trust checks, mappings, ban checks and logs all see the same
		/// dotted-quad form the ban lists use.</summary>
		internal static IPEndPoint Normalize(IPEndPoint endpoint)
		{
			if (endpoint == null)
				return null;

			var address = endpoint.Address;
			if (address.IsIPv4MappedOnIPv6())
				address = address.MapToIPv4();

			return ReferenceEquals(address, endpoint.Address) ? endpoint : new IPEndPoint(address, endpoint.Port);
		}

		public void Dispose()
		{
			running = false;
			try { listener?.Stop(); }
			catch { /* already stopped */ }
		}
	}
}
