using System.Buffers;
using System.Security.Cryptography;

namespace Dtls.Core.Handshake;

// The handshake messages so far, as the Finished, CertificateVerify and the extended master secret
// hash them: each as one fragment covering its whole body (RFC 6347 section 4.2.6), whatever fragments it
// travelled in. The cipher suite, and with it the hash, is only known once the ServerHello is in, so
// the bytes are kept in a pooled buffer rather than hashed as they come; a DTLS 1.2 handshake is a few
// kilobytes.
internal sealed class Transcript : IDisposable
{
    private byte[] _buffer = ArrayPool<byte>.Shared.Rent(4096);

    public ReadOnlySpan<byte> Bytes => _buffer.AsSpan(0, Length);

    public int Length { get; private set; }

    // Goes back to an earlier length, undoing the messages added since.
    public void Truncate(int length) => Length = Math.Min(Length, length);

    public void Add(HandshakeMessage message)
    {
        Ensure(HandshakeFragment.HeaderSize + message.Body.Length);
        Span<byte> header = _buffer.AsSpan(Length, HandshakeFragment.HeaderSize);
        header[0] = (byte)message.Type;
        WriteUInt24(header[1..], message.Body.Length);
        header[4] = (byte)(message.MessageSeq >> 8);
        header[5] = (byte)message.MessageSeq;
        WriteUInt24(header[6..], 0);
        WriteUInt24(header[9..], message.Body.Length);
        message.Body.CopyTo(_buffer.AsSpan(Length + HandshakeFragment.HeaderSize));
        Length += HandshakeFragment.HeaderSize + message.Body.Length;
    }

    // DTLS 1.3 hashes messages as TLS 1.3 does, with only the type and length in front (RFC 9147 section 5.2).
    public void Add13(HandshakeType type, ReadOnlySpan<byte> body)
    {
        Ensure(4 + body.Length);
        Span<byte> header = _buffer.AsSpan(Length, 4);
        header[0] = (byte)type;
        WriteUInt24(header[1..], body.Length);
        body.CopyTo(_buffer.AsSpan(Length + 4));
        Length += 4 + body.Length;
    }

    // The hash with a DTLS 1.3 message added that lacks its last bytes, though its length counts them: what a pre-shared
    // key's binder covers (RFC 9846 section 4.3.11.2).
    public byte[] HashWithPartial(
        HashAlgorithmName algorithm,
        HandshakeType type,
        ReadOnlySpan<byte> body,
        int without
    )
    {
        int length = Length;
        Add13(type, body);
        byte[] hash = CryptographicOperations.HashData(algorithm, Bytes[..^without]);
        Length = length;
        return hash;
    }

    // Another transcript that starts with the same messages.
    public Transcript Copy()
    {
        Transcript copy = new();
        copy.Ensure(Length);
        Bytes.CopyTo(copy._buffer);
        copy.Length = Length;
        return copy;
    }

    // After a HelloRetryRequest the first ClientHello is replaced by a message_hash message holding its
    // hash (RFC 9846 section 4.1).
    public void ReplaceWithMessageHash(HashAlgorithmName algorithm)
    {
        byte[] hash = Hash(algorithm);
        Clear();
        Add13(HandshakeType.MessageHash, hash);
    }

    // Forgets everything, as when a HelloVerifyRequest makes the first ClientHello not count (RFC
    // 6347 section 4.2.1).
    public void Clear() => Length = 0;

    public byte[] Hash(HashAlgorithmName algorithm) =>
        CryptographicOperations.HashData(algorithm, Bytes);

    public void Dispose()
    {
        ArrayPool<byte>.Shared.Return(_buffer);
        _buffer = [];
        Length = 0;
    }

    private static void WriteUInt24(Span<byte> destination, int value)
    {
        destination[0] = (byte)(value >> 16);
        destination[1] = (byte)(value >> 8);
        destination[2] = (byte)value;
    }

    private void Ensure(int more)
    {
        if (Length + more <= _buffer.Length)
        {
            return;
        }

        byte[] larger = ArrayPool<byte>.Shared.Rent(Math.Max(_buffer.Length * 2, Length + more));
        _buffer.AsSpan(0, Length).CopyTo(larger);
        ArrayPool<byte>.Shared.Return(_buffer);
        _buffer = larger;
    }
}
