using System.Security.Cryptography;
using System.Text;
using Dtls.Core.Records;

namespace Dtls.Core.Crypto;

// TLS 1.3's key schedule (RFC 9846 section 7.1) as DTLS 1.3 runs it: HKDF with the suite's hash, and every
// label prefixed "dtls13" rather than "tls13 " (RFC 9147 section 5.9). The early secret
// takes the pre-shared key, or zeros without one; the ECDHE secret is mixed in for the handshake secret, and the master
// secret follows from it.
internal sealed class KeySchedule13 : IDisposable
{
    // RFC 9147 section 5.9.
    public const string DtlsPrefix = "dtls13";

    private readonly HashAlgorithmName _hash;
    private readonly string _prefix;
    private byte[] _secret;

    public KeySchedule13(
        HashAlgorithmName hash,
        string prefix = DtlsPrefix,
        ReadOnlySpan<byte> preSharedKey = default
    )
    {
        _hash = hash;
        _prefix = prefix;
        HashLength = Prf.HashSize(hash);
        _secret = new byte[HashLength];
        ReadOnlySpan<byte> ikm = preSharedKey.IsEmpty ? new byte[HashLength] : preSharedKey;
        _ = HKDF.Extract(hash, ikm, new byte[HashLength], _secret);
    }

    public int HashLength { get; }

    // The current stage's secret: early, then handshake, then master.
    public ReadOnlySpan<byte> Secret => _secret;

    public static byte[] ExpandLabel(
        HashAlgorithmName hash,
        string prefix,
        ReadOnlySpan<byte> secret,
        string label,
        ReadOnlySpan<byte> context,
        int length
    )
    {
        byte[] output = new byte[length];
        ExpandLabel(hash, prefix, secret, label, context, output);
        return output;
    }

    // HKDF-Expand-Label: HkdfLabel { uint16 length; opaque label<7..255> = prefix + label; opaque
    // context<0..255> }.
    public static void ExpandLabel(
        HashAlgorithmName hash,
        string prefix,
        ReadOnlySpan<byte> secret,
        string label,
        ReadOnlySpan<byte> context,
        Span<byte> output
    )
    {
        int labelLength = Encoding.ASCII.GetByteCount(prefix) + Encoding.ASCII.GetByteCount(label);
        Span<byte> info = stackalloc byte[2 + 1 + labelLength + 1 + context.Length];
        info[0] = (byte)(output.Length >> 8);
        info[1] = (byte)output.Length;
        info[2] = (byte)labelLength;
        int at = 3 + Encoding.ASCII.GetBytes(prefix, info[3..]);
        at += Encoding.ASCII.GetBytes(label, info[at..]);
        info[at++] = (byte)context.Length;
        context.CopyTo(info[at..]);
        HKDF.Expand(hash, secret, output, info);
    }

    // The binder that proves the client holds a pre-shared key (RFC 9846 section 4.3.11.2), over the transcript through
    // the ClientHello's identities. The label keeps external keys and tickets apart.
    public static byte[] Binder(
        HashAlgorithmName hash,
        string prefix,
        ReadOnlySpan<byte> preSharedKey,
        string label,
        ReadOnlySpan<byte> transcriptHash
    )
    {
        using KeySchedule13 schedule = new(hash, prefix, preSharedKey);
        byte[] binderKey = schedule.DeriveSecret(label, CryptographicOperations.HashData(hash, []));
        try
        {
            return VerifyData(hash, prefix, binderKey, transcriptHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(binderKey);
        }
    }

    // The traffic keys of a traffic secret (RFC 9846 section 7.3, RFC 9147 section 4.2.3): write key, IV and the key
    // that masks record numbers.
    public static TrafficKeys Keys(
        CipherSuiteInfo suite,
        string prefix,
        ReadOnlySpan<byte> trafficSecret
    ) =>
        new(
            ExpandLabel(suite.PrfHash, prefix, trafficSecret, "key", [], suite.KeyLength),
            ExpandLabel(suite.PrfHash, prefix, trafficSecret, "iv", [], suite.FixedIvLength),
            ExpandLabel(suite.PrfHash, prefix, trafficSecret, "sn", [], suite.KeyLength)
        );

    public static RecordCipher13 RecordCipher(
        CipherSuiteInfo suite,
        string prefix,
        ReadOnlySpan<byte> trafficSecret
    )
    {
        using TrafficKeys keys = Keys(suite, prefix, trafficSecret);
        return new RecordCipher13(suite, keys);
    }

    // The secret after a KeyUpdate (RFC 9846 section 7.2).
    public static byte[] NextTrafficSecret(
        HashAlgorithmName hash,
        string prefix,
        ReadOnlySpan<byte> trafficSecret
    ) => ExpandLabel(hash, prefix, trafficSecret, "traffic upd", [], Prf.HashSize(hash));

    // Finished's verify_data (RFC 9846 section 4.5.3): HMAC(finished_key, transcript hash).
    public static byte[] VerifyData(
        HashAlgorithmName hash,
        string prefix,
        ReadOnlySpan<byte> baseKey,
        ReadOnlySpan<byte> transcriptHash
    )
    {
        byte[] finishedKey = ExpandLabel(hash, prefix, baseKey, "finished", [], Prf.HashSize(hash));
        try
        {
            return CryptographicOperations.HmacData(hash, finishedKey, transcriptHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(finishedKey);
        }
    }

    // TLS-Exporter (RFC 9846 section 7.5): HKDF-Expand-Label(Derive-Secret(exporter_master_secret, label, ""),
    // "exporter", Hash(context), length). TLS 1.3 does not tell an empty context from none.
    public static void Export(
        HashAlgorithmName hash,
        string prefix,
        ReadOnlySpan<byte> exporterMasterSecret,
        string label,
        ReadOnlySpan<byte> context,
        Span<byte> destination
    )
    {
        int length = Prf.HashSize(hash);
        Span<byte> emptyHash = stackalloc byte[length];
        _ = CryptographicOperations.HashData(hash, [], emptyHash);
        byte[] secret = ExpandLabel(hash, prefix, exporterMasterSecret, label, emptyHash, length);
        Span<byte> contextHash = stackalloc byte[length];
        _ = CryptographicOperations.HashData(hash, context, contextHash);
        ExpandLabel(hash, prefix, secret, "exporter", contextHash, destination);
        CryptographicOperations.ZeroMemory(secret);
    }

    // Advances to the next stage: Extract(Derive-Secret(secret, "derived", ""), input). The handshake
    // stage takes the ECDHE shared secret; the master stage takes zeros.
    public void Advance(ReadOnlySpan<byte> input)
    {
        Span<byte> emptyHash = stackalloc byte[HashLength];
        _ = CryptographicOperations.HashData(_hash, [], emptyHash);
        byte[] derived = DeriveSecret("derived", emptyHash);
        byte[] next = new byte[HashLength];
        ReadOnlySpan<byte> ikm = input.IsEmpty ? new byte[HashLength] : input;
        _ = HKDF.Extract(_hash, ikm, derived, next);
        CryptographicOperations.ZeroMemory(derived);
        CryptographicOperations.ZeroMemory(_secret);
        _secret = next;
    }

    // Derive-Secret(secret, label, messages) with the transcript's hash already taken.
    public byte[] DeriveSecret(string label, ReadOnlySpan<byte> transcriptHash) =>
        ExpandLabel(_hash, _prefix, _secret, label, transcriptHash, HashLength);

    public void Dispose() => CryptographicOperations.ZeroMemory(_secret);
}
