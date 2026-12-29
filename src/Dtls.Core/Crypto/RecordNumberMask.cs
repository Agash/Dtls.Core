using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Dtls.Core.Crypto;

// What hides DTLS 1.3 record numbers on the wire: a mask made from the first 16 bytes of each record's ciphertext
// with a key of its own (RFC 9147 section 4.2.3).
internal abstract class RecordNumberMask : IDisposable
{
    public const int SourceLength = 16;

    private RecordNumberMask() { }

    public static RecordNumberMask Create(CipherSuiteInfo suite, ReadOnlySpan<byte> key) =>
        suite.Aead == AeadKind.ChaCha20Poly1305 ? new ChaChaMask(key) : new AesMask(key);

    public abstract void Compute(ReadOnlySpan<byte> ciphertext, Span<byte> mask);

    public abstract void Dispose();

    // The ChaCha20 block function (RFC 8439 section 2.3). .NET has ChaCha20 only inside its AEAD, and the mask is the
    // raw keystream.
    internal static void ChaCha20Block(
        ReadOnlySpan<byte> key,
        uint counter,
        ReadOnlySpan<byte> nonce,
        Span<byte> output
    )
    {
        Span<uint> state = stackalloc uint[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++)
        {
            state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(4 * i)..]);
        }

        state[12] = counter;
        for (int i = 0; i < 3; i++)
        {
            state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[(4 * i)..]);
        }

        Span<uint> working = stackalloc uint[16];
        state.CopyTo(working);
        for (int round = 0; round < 10; round++)
        {
            QuarterRound(working, 0, 4, 8, 12);
            QuarterRound(working, 1, 5, 9, 13);
            QuarterRound(working, 2, 6, 10, 14);
            QuarterRound(working, 3, 7, 11, 15);
            QuarterRound(working, 0, 5, 10, 15);
            QuarterRound(working, 1, 6, 11, 12);
            QuarterRound(working, 2, 7, 8, 13);
            QuarterRound(working, 3, 4, 9, 14);
        }

        for (int i = 0; i < 16; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(output[(4 * i)..], working[i] + state[i]);
        }

        working.Clear();
        state.Clear();
    }

    private static void QuarterRound(Span<uint> x, int a, int b, int c, int d)
    {
        x[a] += x[b];
        x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d];
        x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b];
        x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d];
        x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 7);
    }

    // The AES suites encrypt the source as one block.
    private sealed class AesMask : RecordNumberMask
    {
        private readonly Aes _aes = Aes.Create();

        public AesMask(ReadOnlySpan<byte> key) => _aes.SetKey(key);

        public override void Compute(ReadOnlySpan<byte> ciphertext, Span<byte> mask)
        {
            Span<byte> block = stackalloc byte[SourceLength];
            _ = _aes.EncryptEcb(ciphertext[..SourceLength], block, PaddingMode.None);
            block[..mask.Length].CopyTo(mask);
        }

        public override void Dispose() => _aes.Dispose();
    }

    // ChaCha20 takes the source's first 4 bytes as the block counter and the other 12 as the nonce.
    private sealed class ChaChaMask(ReadOnlySpan<byte> key) : RecordNumberMask
    {
        private readonly byte[] _key = key.ToArray();

        public override void Compute(ReadOnlySpan<byte> ciphertext, Span<byte> mask)
        {
            Span<byte> block = stackalloc byte[64];
            ChaCha20Block(
                _key,
                BinaryPrimitives.ReadUInt32LittleEndian(ciphertext),
                ciphertext.Slice(4, 12),
                block
            );
            block[..mask.Length].CopyTo(mask);
        }

        public override void Dispose() => CryptographicOperations.ZeroMemory(_key);
    }
}
