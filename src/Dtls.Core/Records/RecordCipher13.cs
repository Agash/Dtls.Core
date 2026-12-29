using System.Buffers.Binary;
using System.Security.Cryptography;
using Dtls.Core.Crypto;

namespace Dtls.Core.Records;

// Protects and opens the records of one DTLS 1.3 epoch in one direction (RFC 9846 section 5.2, RFC 9147 section 4).
// The nonce is the IV xor the 64-bit record sequence number; the additional data is the record's unified header with
// the sequence number in the clear; the plaintext ends with the true content type.
internal sealed class RecordCipher13(CipherSuiteInfo suite, TrafficKeys keys) : IDisposable
{
    private readonly Aead _aead = Aead.Create(suite, keys.Key);
    private readonly RecordNumberMask _mask = RecordNumberMask.Create(suite, keys.SequenceKey);
    private readonly byte[] _iv = [.. keys.Iv];

    // The length of the tag that follows each ciphertext.
    public int TagLength => _aead.TagLength;

    // The records that may fail to authenticate under these keys (RFC 9147 section 4.5.3).
    public long IntegrityLimit { get; } = suite.IntegrityLimit;

    // Encrypts content || type in place; the tag follows. Returns the ciphertext's length.
    public int Seal(ulong sequence, ReadOnlySpan<byte> header, Span<byte> inner, int innerLength)
    {
        Span<byte> nonce = stackalloc byte[Aead.NonceLength];
        Nonce(sequence, nonce);
        Span<byte> text = inner[..innerLength];
        _aead.Encrypt(nonce, text, text, inner.Slice(innerLength, TagLength), header);
        return innerLength + TagLength;
    }

    // Decrypts a record in place; returns the inner plaintext's length, or -1 when it does not authenticate.
    public int Open(ulong sequence, ReadOnlySpan<byte> header, Span<byte> ciphertext)
    {
        int length = ciphertext.Length - TagLength;
        if (length < 1)
        {
            return -1;
        }

        Span<byte> nonce = stackalloc byte[Aead.NonceLength];
        Nonce(sequence, nonce);
        return _aead.TryDecrypt(nonce, ciphertext[..length], ciphertext[length..], header)
            ? length
            : -1;
    }

    // The mask for the record number, from the start of the ciphertext.
    public void Mask(ReadOnlySpan<byte> ciphertext, Span<byte> mask) =>
        _mask.Compute(ciphertext, mask);

    public void Dispose()
    {
        _aead.Dispose();
        _mask.Dispose();
        CryptographicOperations.ZeroMemory(_iv);
    }

    // RFC 9846 section 5.3: the sequence number, big-endian and left-padded to the IV's length, xor the IV.
    private void Nonce(ulong sequence, Span<byte> nonce)
    {
        _iv.CopyTo(nonce);
        ulong low = BinaryPrimitives.ReadUInt64BigEndian(nonce[4..]) ^ sequence;
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], low);
    }
}
