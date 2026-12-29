using System.Security.Cryptography;

namespace Dtls.Core.Crypto;

// A cipher suite's AEAD under one key, over the platform's implementation. The ciphertext may take the plaintext's
// place in both directions.
internal abstract class Aead : IDisposable
{
    public const int NonceLength = 12;

    private Aead(int tagLength) => TagLength = tagLength;

    public int TagLength { get; }

    public static Aead Create(CipherSuiteInfo suite, ReadOnlySpan<byte> key) =>
        suite.Aead switch
        {
            AeadKind.AesGcm => new Gcm(key, suite.TagLength),
            AeadKind.AesCcm => new Ccm(key, suite.TagLength),
            _ => new ChaCha(key, suite.TagLength),
        };

    public abstract void Encrypt(
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> additional
    );

    // Decrypts in place; false when the text does not authenticate, which clears it.
    public bool TryDecrypt(
        ReadOnlySpan<byte> nonce,
        Span<byte> text,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> additional
    )
    {
        try
        {
            Decrypt(nonce, text, tag, additional);
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            // Deliberately not logged here: the record layer drops such a record and counts it (RFC 6347 section
            // 4.1.2.7, RFC 9147 section 4.5.2).
            return false;
        }
    }

    public abstract void Dispose();

    protected abstract void Decrypt(
        ReadOnlySpan<byte> nonce,
        Span<byte> text,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> additional
    );

    private sealed class Gcm(ReadOnlySpan<byte> key, int tagLength) : Aead(tagLength)
    {
        private readonly AesGcm _aes = new(key, tagLength);

        public override void Encrypt(
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext,
            Span<byte> tag,
            ReadOnlySpan<byte> additional
        ) => _aes.Encrypt(nonce, plaintext, ciphertext, tag, additional);

        public override void Dispose() => _aes.Dispose();

        protected override void Decrypt(
            ReadOnlySpan<byte> nonce,
            Span<byte> text,
            ReadOnlySpan<byte> tag,
            ReadOnlySpan<byte> additional
        ) => _aes.Decrypt(nonce, text, tag, text, additional);
    }

    private sealed class Ccm(ReadOnlySpan<byte> key, int tagLength) : Aead(tagLength)
    {
        private readonly AesCcm _aes = new(key);

        public override void Encrypt(
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext,
            Span<byte> tag,
            ReadOnlySpan<byte> additional
        ) => _aes.Encrypt(nonce, plaintext, ciphertext, tag, additional);

        public override void Dispose() => _aes.Dispose();

        protected override void Decrypt(
            ReadOnlySpan<byte> nonce,
            Span<byte> text,
            ReadOnlySpan<byte> tag,
            ReadOnlySpan<byte> additional
        ) => _aes.Decrypt(nonce, text, tag, text, additional);
    }

    private sealed class ChaCha(ReadOnlySpan<byte> key, int tagLength) : Aead(tagLength)
    {
        private readonly ChaCha20Poly1305 _chacha = new(key);

        public override void Encrypt(
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext,
            Span<byte> tag,
            ReadOnlySpan<byte> additional
        ) => _chacha.Encrypt(nonce, plaintext, ciphertext, tag, additional);

        public override void Dispose() => _chacha.Dispose();

        protected override void Decrypt(
            ReadOnlySpan<byte> nonce,
            Span<byte> text,
            ReadOnlySpan<byte> tag,
            ReadOnlySpan<byte> additional
        ) => _chacha.Decrypt(nonce, text, tag, text, additional);
    }
}
