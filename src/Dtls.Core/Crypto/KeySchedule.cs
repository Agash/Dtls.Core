using System.Buffers.Binary;
using System.Security.Cryptography;
using Dtls.Core.Records;

namespace Dtls.Core.Crypto;

// TLS 1.2's key schedule (RFC 5246 sections 6.3, 7.4.9 and 8.1) with the extended master secret of RFC 7627
// and the keying material exporter of RFC 5705.
internal static class KeySchedule
{
    public const int MasterSecretLength = 48;
    public const int VerifyDataLength = 12;

    // The premaster secret of the suites with a pre-shared key: the ECDHE secret (RFC 5489 section 2), or as many zeros
    // as the key has bytes when there is none (RFC 4279 section 2), then the key, each behind its length.
    public static byte[] PremasterSecret(
        ReadOnlySpan<byte> ecdheSecret,
        ReadOnlySpan<byte> preSharedKey
    )
    {
        int otherLength = ecdheSecret.IsEmpty ? preSharedKey.Length : ecdheSecret.Length;
        byte[] secret = new byte[2 + otherLength + 2 + preSharedKey.Length];
        BinaryPrimitives.WriteUInt16BigEndian(secret, (ushort)otherLength);
        ecdheSecret.CopyTo(secret.AsSpan(2));
        Span<byte> key = secret.AsSpan(2 + otherLength);
        BinaryPrimitives.WriteUInt16BigEndian(key, (ushort)preSharedKey.Length);
        preSharedKey.CopyTo(key[2..]);
        return secret;
    }

    // With the extended master secret the secret is bound to the whole handshake up to the client's
    // key exchange (its session hash), not just the two randoms.
    public static byte[] MasterSecret(
        CipherSuiteInfo suite,
        ReadOnlySpan<byte> premasterSecret,
        bool extended,
        ReadOnlySpan<byte> sessionHash,
        ReadOnlySpan<byte> clientRandom,
        ReadOnlySpan<byte> serverRandom
    )
    {
        byte[] master = new byte[MasterSecretLength];
        if (extended)
        {
            Prf.Compute(
                suite.PrfHash,
                premasterSecret,
                "extended master secret",
                sessionHash,
                master
            );
        }
        else
        {
            Prf.Compute(
                suite.PrfHash,
                premasterSecret,
                "master secret",
                clientRandom,
                serverRandom,
                master
            );
        }

        return master;
    }

    // One side's record cipher of epoch 1: key_block = PRF(master, "key expansion", server_random || client_random),
    // which holds the client's key, the server's key, the client's IV and the server's IV.
    public static RecordCipher RecordCipher(
        CipherSuiteInfo suite,
        ReadOnlySpan<byte> masterSecret,
        bool client,
        ReadOnlySpan<byte> clientRandom,
        ReadOnlySpan<byte> serverRandom
    )
    {
        int key = suite.KeyLength;
        int iv = suite.FixedIvLength;
        byte[] block = new byte[(2 * key) + (2 * iv)];
        try
        {
            Prf.Compute(
                suite.PrfHash,
                masterSecret,
                "key expansion",
                serverRandom,
                clientRandom,
                block
            );
            return new RecordCipher(
                suite,
                block.AsSpan(client ? 0 : key, key),
                block.AsSpan((2 * key) + (client ? 0 : iv), iv)
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block);
        }
    }

    // A Finished message's verify_data over the transcript's hash.
    public static byte[] VerifyData(
        CipherSuiteInfo suite,
        ReadOnlySpan<byte> masterSecret,
        bool client,
        ReadOnlySpan<byte> transcriptHash
    )
    {
        byte[] verifyData = new byte[VerifyDataLength];
        Prf.Compute(
            suite.PrfHash,
            masterSecret,
            client ? "client finished" : "server finished",
            transcriptHash,
            verifyData
        );
        return verifyData;
    }

    // RFC 5705 section 4: PRF(master, label, client_random || server_random [|| context length || context]).
    public static void Export(
        CipherSuiteInfo suite,
        ReadOnlySpan<byte> masterSecret,
        string label,
        ReadOnlySpan<byte> clientRandom,
        ReadOnlySpan<byte> serverRandom,
        ReadOnlySpan<byte> context,
        bool useContext,
        Span<byte> destination
    )
    {
        int length =
            clientRandom.Length + serverRandom.Length + (useContext ? 2 + context.Length : 0);
        Span<byte> seed = length <= 256 ? stackalloc byte[length] : new byte[length];
        clientRandom.CopyTo(seed);
        serverRandom.CopyTo(seed[clientRandom.Length..]);
        if (useContext)
        {
            int at = clientRandom.Length + serverRandom.Length;
            seed[at] = (byte)(context.Length >> 8);
            seed[at + 1] = (byte)context.Length;
            context.CopyTo(seed[(at + 2)..]);
        }

        Prf.Compute(suite.PrfHash, masterSecret, label, seed, destination);
    }
}
