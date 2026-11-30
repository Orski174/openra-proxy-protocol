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
using System.Diagnostics;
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
	///    the per-address cap is keyed on the real client address a
	///    trusted peer's header names (in the usual deployment every
	///    player arrives from the same proxy, so keying on the proxy
	///    would throttle them all together), on the TCP peer's own
	///    address for untrusted peers, and on a /64 for IPv6
	///    (configurable); anything over a cap is refused gracefully at
	///    the door;
	///  - a connect timeout to the engine and an overall deadline for the
	///    header handshake;
	///  - idle and (optionally) total timeouts on the relay, enforced
	///    independently of each other and on both directions of the
	///    relay (a peer that stops reading as well as one that stops
	///    sending ends the connection);
	///  - when either relay direction ends, both sockets are closed
	///    together, so a kicked or half-dead peer cannot hold its thread,
	///    buffers and file descriptors indefinitely; every connection
	///    runs on dedicated threads (three per connection at most, and
	///    the cap bounds the connections), never on shared worker
	///    threads.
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
				$"{(options.MaxConnectionsPerIp > 0 ? $"({options.MaxConnectionsPerIp} per address, IPv6 keyed by /{options.MaxConnectionsPerIpV6PrefixBits})" : "(per address: unlimited)")}");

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

				// Trust is decided here, once: the per-address slot for a
				// trusted peer is taken later, on the real client address
				// its header names (see ReserveRealSlot).
				var trustedPeer = trusted.Contains(peer.Address);

				// Reserve the slot here, on the accept thread, so the cap is
				// exact: a connection beyond it is refused gracefully and
				// never reaches the engine or a handler thread. From here
				// on the reservation has one owner, the handler, which
				// releases it in its own finally on every path (see
				// Handle).
				if (!ReserveSlot(peer, trustedPeer, out var perIpKey))
				{
					Close(client);
					continue;
				}

				// One thread per connection: a game server has a handful of
				// players, and blocking reads keep the PROXY parsing simple
				// and off the engine's single event thread.
				var thread = new Thread(() =>
				{
					Handle(client, peer, trustedPeer, perIpKey);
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
					ReleaseSlot(perIpKey);
					Close(client);
				}
			}
		}

		/// <summary>Account one connection against the global cap, and -
		/// for a peer we will not parse - against the per-address cap on
		/// its own address. False means: refuse it gracefully. On success
		/// <paramref name="perIpKey"/> is the per-address key the
		/// connection now holds (null for a trusted peer, whose
		/// per-address slot is taken later on the header's address, or
		/// when the per-address cap is off); the caller passes it to
		/// <see cref="Handle"/>, whose finally is the one owner that
		/// releases it on every path.
		///
		/// A trusted peer gets no per-address slot here: the address it
		/// will be counted under is not the TCP peer's (in the usual
		/// deployment every player arrives from the same proxy, so a cap
		/// on the peer would throttle them all together), but the real
		/// client address the header will name; that slot is taken once
		/// the header is parsed (see <see cref="ReserveRealSlot"/>).
		/// Until then the global cap bounds how many half-open handshakes
		/// a trusted peer can hold.</summary>
		bool ReserveSlot(IPEndPoint peer, bool trustedPeer, out string perIpKey)
		{
			perIpKey = null;
			lock (connectionLock)
			{
				if (activeConnections >= options.MaxConnections)
				{
					Log($"connection limit of {options.MaxConnections} reached; refusing {peer}");
					return false;
				}

				if (!trustedPeer && options.MaxConnectionsPerIp > 0)
				{
					var key = PerIpKey(peer.Address);
					if (!TryReservePerIp(key, peer.ToString()))
						return false;

					perIpKey = key;
				}

				activeConnections++;
				return true;
			}
		}

		/// <summary>Take the per-address slot for a trusted peer's real
		/// client address, after the header has named it. False means the
		/// address is over the cap: refuse gracefully. The global slot
		/// must already be held, and the caller releases the per-address
		/// slot under this key in its own finally on every path.</summary>
		bool ReserveRealSlot(string key, IPEndPoint real, IPEndPoint peer)
		{
			lock (connectionLock)
			{
				if (!TryReservePerIp(key, $"peer {peer}, client {real}"))
					return false;

				return true;
			}
		}

		/// <summary>Take one slot for <paramref name="key"/>. Caller holds
		/// <see cref="connectionLock"/>. False means the address is over
		/// the per-address cap.</summary>
		bool TryReservePerIp(string key, string subject)
		{
			int perIp;
			connectionsPerIp.TryGetValue(key, out perIp);
			if (perIp >= options.MaxConnectionsPerIp)
			{
				Log($"connection limit of {options.MaxConnectionsPerIp} per address reached for {key} ({subject}); refusing");
				return false;
			}

			connectionsPerIp[key] = perIp + 1;
			return true;
		}

		/// <summary>The per-address cap key. IPv6 addresses sharing the
		/// configured prefix length share one bucket: an ISP typically
		/// hands each subscriber a whole /64, so counting full addresses
		/// would give one subscriber 2^64 chances at the cap. IPv4 is
		/// keyed on the full address. The "/n" suffix keeps a masked IPv6
		/// key distinct from any plain address string.</summary>
		string PerIpKey(IPAddress address)
		{
			if (address == null)
				return null;

			var key = address;
			if (key.IsIPv4MappedOnIPv6())
				key = key.MapToIPv4();

			if (key.AddressFamily == AddressFamily.InterNetworkV6
				&& options.MaxConnectionsPerIpV6PrefixBits < 128)
			{
				var bytes = key.GetAddressBytes();
				MaskPrefix(bytes, options.MaxConnectionsPerIpV6PrefixBits);
				return $"{new IPAddress(bytes)}/{options.MaxConnectionsPerIpV6PrefixBits}";
			}

			return key.ToString();
		}

		static void MaskPrefix(byte[] bytes, int bits)
		{
			var fullBytes = bits / 8;
			var remainder = bits % 8;
			if (remainder != 0)
				bytes[fullBytes] &= (byte)(0xFF << (8 - remainder));

			for (var i = remainder == 0 ? fullBytes : fullBytes + 1; i < bytes.Length; i++)
				bytes[i] = 0;
		}

		/// <summary>Release one connection's accounting: the per-address
		/// slot under the key the handler counted it under (null when no
		/// per-address slot was taken), and the global slot.</summary>
		void ReleaseSlot(string perIpKey)
		{
			lock (connectionLock)
			{
				if (perIpKey != null)
					ReleasePerIpUnderLock(perIpKey);

				activeConnections--;
			}
		}

		/// <summary>Give back one per-address slot.</summary>
		void ReleasePerIp(string key)
		{
			if (key == null)
				return;

			lock (connectionLock)
				ReleasePerIpUnderLock(key);
		}

		/// <summary>Give back one per-address slot. Caller holds
		/// <see cref="connectionLock"/>.</summary>
		void ReleasePerIpUnderLock(string key)
		{
			int perIp;
			if (connectionsPerIp.TryGetValue(key, out perIp))
			{
				if (perIp <= 1)
					connectionsPerIp.Remove(key);
				else
					connectionsPerIp[key] = perIp - 1;
			}
		}

		void Handle(TcpClient client, IPEndPoint peer, bool trustedPeer, string perIpKey)
		{
			try
			{
				HandleConnection(client, peer, trustedPeer, perIpKey);
			}
			catch (Exception e)
			{
				// One broken connection must never take the accept loop
				// down with it.
				Log($"connection handler error: {e.Message}");
			}
			finally
			{
				// One owner, one release: what ReserveSlot reserved - the
				// global slot, plus the per-address slot an untrusted peer
				// holds under this key - comes back here on every path,
				// including an exception before HandleConnection even
				// reached its own accounting. The per-address slot a
				// trusted peer takes later, on its header's address, is
				// HandleConnection's to release.
				Close(client);
				ReleaseSlot(perIpKey);
			}
		}

		void HandleConnection(TcpClient client, IPEndPoint peer, bool trustedPeer, string acceptPerIpKey)
		{
			// The per-address slot taken inside this method (a trusted
			// peer's real client address, once the header names it) is
			// released in the finally below, on every path, including an
			// exception. The slot taken at accept - the global one, plus
			// the per-address one for an untrusted peer - belongs to
			// Handle, whose finally releases it.
			string perIpKey = null;
			IPEndPoint real = null;
			IPEndPoint local = null;
			TcpClient upstream = null;
			try
			{
				client.NoDelay = true;

				if (trustedPeer)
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

					// Now that the header has named the client, take the
					// per-address slot on the real client address: this is
					// the cap that must not be shared by everyone behind
					// the proxy. Over the cap: refuse gracefully. The key
					// is computed before the reservation, so the slot and
					// the key this finally releases can never disagree.
					if (options.MaxConnectionsPerIp > 0)
					{
						var key = PerIpKey(real.Address);
						if (!ReserveRealSlot(key, real, peer))
						{
							Close(client);
							return;
						}

						perIpKey = key;
					}
				}
				else
				{
					// Never parse an untrusted peer: its bytes flow to the
					// engine untouched, and its real address is its own -
					// which is also the address the per-address slot was
					// taken on at accept (released by Handle).
					real = peer;
					Log($"untrusted peer {peer} passes through unparsed");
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

				upstream = ConnectUpstream(real);
				if (upstream == null)
				{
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
				local = Normalize((IPEndPoint)upstream.Client.LocalEndPoint);
				mappings[local] = real;

				Relay(client.Client, upstream.Client);
			}
			catch (Exception e)
			{
				Log($"error handling {peer}: {e.Message}");
			}
			finally
			{
				// Every path disposes the upstream socket it opened - a
				// failed connect, a relay error, an unexpected exception -
				// so a bad join cannot leak a file descriptor. Closing a
				// socket that Relay already closed is not an error.
				if (upstream != null)
					Close(upstream);

				// Every path drops the mapping - including a Relay that
				// threw before either relay direction got going (a relay
				// thread that could not be started, say) - so no stale
				// entry survives to stamp a later connection with a
				// former player's address. Only if it is still ours: a
				// newer connection may already have reused the (now
				// closed) loopback port, and its fresh mapping must
				// survive; and if the trait consumed the mapping (the
				// client joined), this removes nothing.
				if (local != null)
					RemoveMappingIfOurs(local, real);

				if (perIpKey != null)
					ReleasePerIp(perIpKey);
			}
		}

		/// <summary>
		/// Connect to the engine with a timeout. Returns null - after
		/// disposing the socket it opened - when the engine did not accept:
		/// the engine stops listening while a game runs, so a connect can
		/// fail on every join for a whole match, and each attempt must not
		/// leak a file descriptor.
		/// </summary>
		TcpClient ConnectUpstream(IPEndPoint real)
		{
			var upstream = new TcpClient();
			var connected = false;
			try
			{
				// A connect without a timeout can hang the handler thread on
				// a black-holed route; bound it like every other phase.
				// BeginConnect hands its completion to the shared thread
				// pool, which is harmless here: nothing in the door blocks
				// a pool thread, and the wait below is bounded by the
				// timeout either way.
				var pending = upstream.Client.BeginConnect(upstreamAddress, upstreamPort, null, null);
				if (!pending.AsyncWaitHandle.WaitOne(options.ConnectTimeoutMs))
				{
					Log($"the engine at {upstreamAddress}:{upstreamPort} did not accept within {options.ConnectTimeoutMs} ms for {real}; closing");
					return null;
				}

				upstream.Client.EndConnect(pending);
				connected = true;
				return upstream;
			}
			catch (Exception e)
			{
				// The engine stops listening while a game runs; the player
				// sees the same thing they would today.
				Log($"cannot reach the engine at {upstreamAddress}:{upstreamPort} for {real}: {e.Message}; closing");
				return null;
			}
			finally
			{
				if (!connected)
					Close(upstream);
			}
		}

		void Relay(Socket client, Socket upstream)
		{
			using (var done = new ManualResetEvent(false))
			{
				// Dedicated threads, not the shared .NET worker pool: each
				// direction blocks in Receive for the connection's whole
				// life, and at a full cap that must never hold - or wait
				// behind - shared worker threads, which the rest of the
				// process needs and which .NET replaces only slowly once
				// they are all blocked. Dedicated threads stay bounded:
				// at most three per connection (this handler plus the two
				// directions), and the global cap bounds the connections.
				// (Async I/O would avoid the threads too, but would turn
				// the deliberately simple blocking read loop into a state
				// machine for no gain at a game server's scale.)
				var toUpstream = new Thread(() => Copy(client, upstream, done))
				{ IsBackground = true, Name = "openra-realip-relay" };
				var toClient = new Thread(() => Copy(upstream, client, done))
				{ IsBackground = true, Name = "openra-realip-relay" };
				toUpstream.Start();
				toClient.Start();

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
				// A monotonic clock: a wall-clock step must not stretch or
				// cut the total deadline.
				var deadline = totalTimeoutMs > 0 ? Stopwatch.StartNew() : null;
				var buffer = new byte[65536];

				while (true)
				{
					// Budget this receive with the idle timeout and, taken
					// from the same budget, the total deadline. The
					// deadline is enforced even when the idle timeout is
					// disabled (0): "no idle limit" must not quietly mean
					// "no limit at all" for a connection that never speaks
					// again.
					var budget = int.MaxValue;
					if (deadline != null)
					{
						var remaining = totalTimeoutMs - (int)deadline.ElapsedMilliseconds;
						if (remaining <= 0)
							break;

						budget = remaining;
					}

					if (idleTimeoutMs > 0 && idleTimeoutMs < budget)
						budget = idleTimeoutMs;

					if (budget < int.MaxValue)
					{
						try { from.ReceiveTimeout = Math.Max(1, budget); }
						catch { /* the socket may already be closed */ }

						// The send path is bounded by the same budget: a
						// peer that stops reading must not hold this
						// thread either (a Send without a timeout would
						// block until the other direction's receive
						// timeout happened to end the relay - or forever,
						// when no timeout is configured).
						try { to.SendTimeout = Math.Max(1, budget); }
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
