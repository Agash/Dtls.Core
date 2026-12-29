using System.Buffers.Binary;
using System.Security.Cryptography;
using Dtls.Core.Crypto;

namespace Dtls.Core.Records;

// Protects and opens the records of one DTLS 1.2 epoch in one direction. The additional data binds each record to its
// epoch and sequence number, content type, version and length (RFC 6347 section 4.1.2.1); for a record that carries a
// connection ID the record layer passes RFC 9146 section 5.3's in its place.
//
// AES-GCM (RFC 5288) and AES-CCM (RFC 6655) take a 4-byte salt and an 8-byte explicit nonce, which travels in front of
// the ciphertext: the record's epoch and sequence number, which never repeats under one key. ChaCha20-Poly1305 (RFC
// 7905) takes its 12-byte IV xor that number and sends none.
internal sealed class RecordCipher(
    CipherSuiteInfo suite,
    ReadOnlySpan<byte> key,
    ReadOnlySpan<byte> iv
) : IDisposable
{
    private const int AdditionalDataLength = 13;
    private const int ExplicitNonceLength = 8;

    private readonly Aead _aead = Aead.Create(suite, key);
    private readonly byte[] _iv = iv.ToArray();

    // What a record carries besides its plaintext.
    public int Overhead => PlaintextOffset + _aead.TagLength;

    // Where the plaintext starts inside the protected fragment: after an explicit nonce, if any. A plaintext written
    // there can be sealed in place.
    public int PlaintextOffset => HasExplicitNonce ? ExplicitNonceLength : 0;

    // The records that may fail to authenticate under these keys (RFC 9147 section 4.5.3).
    public long IntegrityLimit { get; } = suite.IntegrityLimit;

    private bool HasExplicitNonce => _iv.Length < Aead.NonceLength;

    // Writes the protected fragment for the plaintext; returns its length.
    public int Seal(
        RecordNumber number,
        ContentType type,
        ReadOnlySpan<byte> plaintext,
        Span<byte> fragment
    )
    {
        Span<byte> additional = stackalloc byte[AdditionalDataLength];
        AdditionalData(number, type, plaintext.Length, additional);
        return Seal(number, additional, plaintext, fragment);
    }

    // Seals with the given additional data. The plaintext may be the fragment's own span at PlaintextOffset.
    public int Seal(
        RecordNumber number,
        ReadOnlySpan<byte> additional,
        ReadOnlySpan<byte> plaintext,
        Span<byte> fragment
    )
    {
        Span<byte> nonce = stackalloc byte[Aead.NonceLength];
        if (HasExplicitNonce)
        {
            BinaryPrimitives.WriteUInt64BigEndian(fragment, number.Combined);
        }

        Nonce(number, fragment, nonce);
        Span<byte> body = fragment[PlaintextOffset..];
        _aead.Encrypt(
            nonce,
            plaintext,
            body[..plaintext.Length],
            body.Slice(plaintext.Length, _aead.TagLength),
            additional
        );
        return plaintext.Length + Overhead;
    }

    // Opens a protected fragment in place. The plaintext is left at fragment[offset..offset + length]; returns its
    // length, or -1 when the record does not authenticate.
    public int Open(RecordNumber number, ContentType type, Span<byte> fragment, out int offset)
    {
        Span<byte> additional = stackalloc byte[AdditionalDataLength];
        AdditionalData(number, type, fragment.Length - Overhead, additional);
        return Open(number, additional, fragment, out offset);
    }

    // Opens with the given additional data.
    public int Open(
        RecordNumber number,
        ReadOnlySpan<byte> additional,
        Span<byte> fragment,
        out int offset
    )
    {
        offset = PlaintextOffset;
        int length = fragment.Length - Overhead;
        if (length < 0)
        {
            return -1;
        }

        Span<byte> nonce = stackalloc byte[Aead.NonceLength];
        Nonce(number, fragment, nonce);
        Span<byte> body = fragment[offset..];
        return _aead.TryDecrypt(nonce, body[..length], body[length..], additional) ? length : -1;
    }

    public void Dispose()
    {
        _aead.Dispose();
        CryptographicOperations.ZeroMemory(_iv);
    }

    private static void AdditionalData(
        RecordNumber number,
        ContentType type,
        int plaintextLength,
        Span<byte> destination
    )
    {
        BinaryPrimitives.WriteUInt64BigEndian(destination, number.Combined);
        destination[8] = (byte)type;
        BinaryPrimitives.WriteUInt16BigEndian(destination[9..], ProtocolVersion.Dtls12);
        BinaryPrimitives.WriteUInt16BigEndian(destination[11..], (ushort)plaintextLength);
    }

    private void Nonce(RecordNumber number, ReadOnlySpan<byte> fragment, Span<byte> nonce)
    {
        _iv.CopyTo(nonce);
        if (HasExplicitNonce)
        {
            fragment[..ExplicitNonceLength].CopyTo(nonce[_iv.Length..]);
            return;
        }

        ulong low = BinaryPrimitives.ReadUInt64BigEndian(nonce[4..]) ^ number.Combined;
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], low);
    }
}
