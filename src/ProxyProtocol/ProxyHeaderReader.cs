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

namespace ProxyProtocol
{
	/// <summary>Thrown when a peer that is allowed to send a PROXY header
	/// sends one that is malformed, truncated, oversized, unsupported or
	/// slow to arrive. The caller must close the connection: fail closed.</summary>
	public class ProxyProtocolException : Exception
	{
		public ProxyProtocolException(string message) : base(message) { }
		public ProxyProtocolException(string message, Exception inner) : base(message, inner) { }
	}

	public enum ProxyProtocolVersion
	{
		V1 = 1,
		V2 = 2,
	}

	/// <summary>A successfully parsed PROXY header.</summary>
	public sealed class ProxyHeader
	{
		/// <summary>The address the header claims the client really came
		/// from. For LOCAL/UNKNOWN headers this is the peer's own address.</summary>
		public IPEndPoint Source;

		public ProxyProtocolVersion Version;

		public override string ToString() => $"{Source} (PROXY v{(int)Version})";
	}

	/// <summary>
	/// Reads a PROXY protocol v1 or v2 header off a connected socket.
	///
	/// The caller must have decided this peer is allowed to send a header
	/// (a trust check); the reader itself never asks. It reads exactly the
	/// header bytes, never more, so whatever the client sends after the
	/// header is left for the normal connection to consume. It bounds the
	/// header size and applies a receive timeout, and it fails closed: any
	/// malformed, truncated, oversized or unsupported header throws.
	/// </summary>
	public static class ProxyHeaderReader
	{
		// v1: "PROXY TCP6 <39> <39> <5> <5>\r\n" fits in 107 bytes; HAProxy's own limit.
		public const int MaxV1HeaderLength = 107;

		// v2: 12-byte signature + 4-byte (ver_cmd, fam, len) + len, where len <= 216
		// covers TCP4, TCP6 and the UNIX socket families HAProxy defines.
		public const int MaxV2BodyLength = 216;
		public const int MaxV2HeaderLength = 12 + 4 + MaxV2BodyLength;

		public const int DefaultTimeoutMs = 3000;

		static readonly byte[] V2Signature =
		{
			0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
		};

		static readonly byte[] V1Prefix = Encoding.ASCII.GetBytes("PROXY ");

		/// <summary>
		/// Read the header from <paramref name="socket"/>. Only ever call
		/// this for a peer that is trusted to send a header; for an
		/// untrusted peer skip it entirely so its bytes flow to the
		/// connection untouched.
		/// </summary>
		/// <param name="peer">The TCP peer's endpoint, used as the source for
		/// LOCAL/UNKNOWN headers and for the error messages.</param>
		public static ProxyHeader Read(Socket socket, IPEndPoint peer, int timeoutMs = DefaultTimeoutMs)
		{
			if (socket == null)
				throw new ArgumentNullException(nameof(socket));
			if (peer == null)
				throw new ArgumentNullException(nameof(peer));

			var previousTimeout = socket.ReceiveTimeout;
			try
			{
				socket.ReceiveTimeout = timeoutMs;
				return ReadWithTimeout(socket, peer);
			}
			catch (SocketException e)
			{
				throw new ProxyProtocolException(
					$"Timeout (or reset) while reading the PROXY header from {peer}.", e);
			}
			catch (ObjectDisposedException e)
			{
				throw new ProxyProtocolException($"Connection closed while reading the PROXY header from {peer}.", e);
			}
			finally
			{
				try { socket.ReceiveTimeout = previousTimeout; }
				catch { /* the socket may already be closed */ }
			}
		}

		static ProxyHeader ReadWithTimeout(Socket socket, IPEndPoint peer)
		{
			var prefix = ReadExact(socket, 12, peer);

			if (StartsWith(prefix, V2Signature))
				return ReadV2(socket, prefix, peer);

			if (StartsWith(prefix, V1Prefix))
				return ReadV1(socket, prefix, peer);

			throw new ProxyProtocolException(
				$"Peer {peer} is trusted to send a PROXY header but sent something that is neither v1 nor v2.");
		}

		static ProxyHeader ReadV2(Socket socket, byte[] signature, IPEndPoint peer)
		{
			// signature = the 12-byte v2 signature; read ver_cmd, fam, len next.
			var head = ReadExact(socket, 4, peer);
			var version = (byte)(head[0] >> 4);
			var command = (byte)(head[0] & 0x0F);
			var family = head[1];
			var length = (head[2] << 8) | head[3];

			if (version != 2)
				throw new ProxyProtocolException($"Unsupported PROXY v2 version {version} from {peer}.");
			if (length > MaxV2BodyLength)
				throw new ProxyProtocolException(
					$"PROXY v2 header from {peer} is {length} bytes; the limit is {MaxV2BodyLength}.");

			var body = ReadExact(socket, length, peer);

			// LOCAL: a health check or a connection the proxy makes for
			// itself. There is no forwarded client, so the peer is the client.
			if (command == 0x00)
				return new ProxyHeader { Source = peer, Version = ProxyProtocolVersion.V2 };

			if (command != 0x01)
				throw new ProxyProtocolException($"Unsupported PROXY v2 command 0x{command:X} from {peer}.");

			switch (family)
			{
				case 0x11: // TCP4: src(4) dst(4) sport(2) dport(2)
				{
					if (body.Length < 12)
						throw new ProxyProtocolException($"Truncated PROXY v2 TCP4 header from {peer}.");
					var source = new IPAddress(CopyOf(body, 0, 4));
					var port = (body[8] << 8) | body[9];
					return new ProxyHeader { Source = new IPEndPoint(source, port), Version = ProxyProtocolVersion.V2 };
				}

				case 0x21: // TCP6: src(16) dst(16) sport(2) dport(2)
				{
					if (body.Length < 36)
						throw new ProxyProtocolException($"Truncated PROXY v2 TCP6 header from {peer}.");
					var source = new IPAddress(CopyOf(body, 0, 16));
					if (source.IsIPv4MappedOnIPv6())
						source = source.MapToIPv4();
					var port = (body[32] << 8) | body[33];
					return new ProxyHeader { Source = new IPEndPoint(source, port), Version = ProxyProtocolVersion.V2 };
				}

				case 0x00: // UNSPEC: no meaningful address
					return new ProxyHeader { Source = peer, Version = ProxyProtocolVersion.V2 };

				default:
					throw new ProxyProtocolException(
						$"Unsupported PROXY v2 address family 0x{family:X} from {peer}.");
			}
		}

		static ProxyHeader ReadV1(Socket socket, byte[] start, IPEndPoint peer)
		{
			// The 12 bytes we already read may contain the whole line, so
			// scan them for CRLF before reading more.
			var line = FindLineEnd(start) >= 0
				? CutTo(start, FindLineEnd(start))
				: ReadLineContinuation(socket, start, peer);

			var text = Encoding.ASCII.GetString(line, 0, line.Length - 2); // strip CRLF
			var fields = text.Split(' ');
			if (fields.Length < 2)
				throw new ProxyProtocolException($"Malformed PROXY v1 header from {peer}.");

			var protocol = fields[1];
			if (protocol == "UNKNOWN")
				return new ProxyHeader { Source = peer, Version = ProxyProtocolVersion.V1 };

			if (fields.Length < 6)
				throw new ProxyProtocolException($"Malformed PROXY v1 header from {peer}.");

			if (protocol != "TCP4" && protocol != "TCP6")
				throw new ProxyProtocolException($"Unsupported PROXY v1 protocol '{protocol}' from {peer}.");

			IPAddress address;
			if (!IPAddress.TryParse(fields[2], out address))
				throw new ProxyProtocolException($"Unparsable PROXY v1 source address from {peer}.");

			var familyOk = protocol == "TCP4"
				? address.AddressFamily == AddressFamily.InterNetwork
				: address.AddressFamily == AddressFamily.InterNetworkV6;
			if (!familyOk)
				throw new ProxyProtocolException(
					$"PROXY v1 protocol {protocol} does not match the source address from {peer}.");

			if (protocol == "TCP6" && address.IsIPv4MappedOnIPv6())
				address = address.MapToIPv4();

			int port;
			if (!int.TryParse(fields[4], out port) || port < 0 || port > 65535)
				throw new ProxyProtocolException($"Unparsable PROXY v1 source port from {peer}.");

			return new ProxyHeader { Source = new IPEndPoint(address, port), Version = ProxyProtocolVersion.V1 };
		}

		static byte[] ReadLineContinuation(Socket socket, byte[] start, IPEndPoint peer)
		{
			// Byte by byte up to the v1 limit, so a peer can never push us
			// past it by withholding the CRLF.
			var buffer = new byte[MaxV1HeaderLength];
			Array.Copy(start, buffer, start.Length);
			var length = start.Length;

			while (true)
			{
				if (length >= MaxV1HeaderLength)
					throw new ProxyProtocolException(
						$"PROXY v1 header from {peer} exceeds {MaxV1HeaderLength} bytes.");

				var n = socket.Receive(buffer, length, 1, SocketFlags.None);
				if (n == 0)
					throw new ProxyProtocolException(
						$"Connection closed by {peer} in the middle of a PROXY v1 header.");
				length++;
				if (length >= 2 && buffer[length - 2] == 0x0D && buffer[length - 1] == 0x0A)
					break;
			}

			var line = new byte[length];
			Array.Copy(buffer, line, length);
			return line;
		}

		static int FindLineEnd(byte[] bytes)
		{
			for (var i = 0; i + 1 < bytes.Length; i++)
				if (bytes[i] == 0x0D && bytes[i + 1] == 0x0A)
					return i + 1; // index of the '\n'
			return -1;
		}

		static byte[] CutTo(byte[] bytes, int newlineIndex)
		{
			var line = new byte[newlineIndex + 1];
			Array.Copy(bytes, line, line.Length);
			return line;
		}

		static byte[] ReadExact(Socket socket, int count, IPEndPoint peer)
		{
			if (count == 0)
				return Array.Empty<byte>();

			var buffer = new byte[count];
			var received = 0;
			while (received < count)
			{
				var n = socket.Receive(buffer, received, count - received, SocketFlags.None);
				if (n == 0)
					throw new ProxyProtocolException(
						$"Connection closed by {peer} after {received} of {count} header bytes.");
				received += n;
			}

			return buffer;
		}

		static byte[] CopyOf(byte[] source, int offset, int count)
		{
			var result = new byte[count];
			Array.Copy(source, offset, result, 0, count);
			return result;
		}

		static bool StartsWith(byte[] bytes, byte[] prefix, int maxCompare = int.MaxValue)
		{
			if (bytes.Length < prefix.Length)
				return false;

			var limit = Math.Min(prefix.Length, maxCompare);
			for (var i = 0; i < limit; i++)
				if (bytes[i] != prefix[i])
					return false;

			return true;
		}
	}
}
