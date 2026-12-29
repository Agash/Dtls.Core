using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Dtls.Core.Protocol;

// One key of a server's session tickets, in the shape RFC 5077 section 4 recommends: the key's name, a nonce, and the
// encrypted session with its tag, here with AES-256-GCM.
internal sealed class TicketKey(DateTimeOffset created) : IDisposable
{
    private const int NameLength = 16;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int Overhead = NameLength + NonceLength + TagLength;

    private readonly byte[] _name = RandomNumberGenerator.GetBytes(NameLength);
    private readonly AesGcm _aead = NewCipher();

    public DateTimeOffset Created { get; } = created;

    public byte[] Seal(ReadOnlySpan<byte> state)
    {
        byte[] ticket = new byte[Overhead + state.Length];
        _name.CopyTo(ticket, 0);
        Span<byte> nonce = ticket.AsSpan(NameLength, NonceLength);
        RandomNumberGenerator.Fill(nonce);
        _aead.Encrypt(
            nonce,
            state,
            ticket.AsSpan(NameLength + NonceLength, state.Length),
            ticket.AsSpan(^TagLength..),
            _name
        );
        return ticket;
    }

    public byte[]? Open(ReadOnlySpan<byte> ticket)
    {
        if (ticket.Length <= Overhead || !ticket.StartsWith(_name))
        {
            return null;
        }

        byte[] state = new byte[ticket.Length - Overhead];
        try
        {
            _aead.Decrypt(
                ticket.Slice(NameLength, NonceLength),
                ticket[(NameLength + NonceLength)..^TagLength],
                ticket[^TagLength..],
                state,
                _name
            );
            return state;
        }
        catch (AuthenticationTagMismatchException)
        {
            // Deliberately not logged: anyone can send a changed ticket, and the full handshake that follows is the
            // answer to it.
            return null;
        }
    }

    public void Dispose() => _aead.Dispose();

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The caller owns the cipher."
    )]
    private static AesGcm NewCipher()
    {
        Span<byte> key = stackalloc byte[32];
        RandomNumberGenerator.Fill(key);
        AesGcm aead = new(key, TagLength);
        CryptographicOperations.ZeroMemory(key);
        return aead;
    }
}
