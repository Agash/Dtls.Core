using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Authentication;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Tests;

// Feeds what a peer or the network sends, mutated, to every parser that reads it: the handshake
// message decoders, the record layer, and whole handshakes with datagrams corrupted in flight. Seeds
// are a real handshake's own messages, so mutations reach deep into each format. The seed is fixed so a
// failure reproduces; DTLS_FUZZ_ITERATIONS raises the count for a soak, which has no time limit.
[TestClass]
public sealed class ParserFuzzTests(TestContext testContext) : ConnectionTest(testContext)
{
    private const int Unlimited = int.MaxValue;

    private static readonly int _iterations = int.TryParse(
        Environment.GetEnvironmentVariable("DTLS_FUZZ_ITERATIONS"),
        CultureInfo.InvariantCulture,
        out int iterations
    )
        ? iterations
        : 5_000;

    // A malformed message is refused with a DtlsException, never anything else.
    [TestMethod]
    public async Task HandshakeDecoders_MutatedMessages_FailOnlyWithDtlsException()
    {
        Dictionary<HandshakeType, List<byte[]>> messages = Messages(
            await CaptureAsync(DtlsProtocols.Dtls12)
        );
        (HandshakeType Type, Action<byte[]> Decode)[] decoders =
        [
            (HandshakeType.ClientHello, static b => _ = ClientHello.Decode(b)),
            (HandshakeType.HelloVerifyRequest, static b => _ = HelloVerifyRequest.Decode(b)),
            (HandshakeType.ServerHello, static b => _ = ServerHello.Decode(b)),
            (HandshakeType.Certificate, static b => _ = CertificateMessage.Decode(b)),
            (HandshakeType.ServerKeyExchange, static b => _ = ServerKeyExchange.Decode(b)),
            (HandshakeType.CertificateRequest, static b =>
                _ = Handshake.CertificateRequest.Decode(b)
            ),
            (HandshakeType.ClientKeyExchange, static b => _ = ClientKeyExchange.Decode(b)),
            (HandshakeType.CertificateVerify, static b => _ = CertificateVerify.Decode(b)),
        ];

        foreach ((HandshakeType type, Action<byte[]> decode) in decoders)
        {
            Assert.IsTrue(
                messages.TryGetValue(type, out List<byte[]>? seeds),
                $"no {type} captured"
            );
            decode(seeds[0]); // the seed itself decodes
            Fuzz(type.ToString(), seeds, input =>
            {
                try
                {
                    decode(input);
                }
                catch (DtlsException)
                {
                    // Refused as malformed: what a decoder is for.
                }
            });
        }
    }

    // The record reader drops what it cannot read; nothing a datagram holds makes it throw.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task RecordReader_MutatedDatagrams_AreDroppedNotThrown(DtlsProtocols version)
    {
        List<byte[]> datagrams = await CaptureAsync(version);
        Fuzz($"records {version}", datagrams, static input =>
        {
            using RecordReader records = new();
            Discard handler = default;
            records.Read(input, ref handler);
        });
    }

    // A handshake whose datagrams are corrupted in flight completes or fails as a handshake or on its time limit, on
    // both sides, and never hangs.
    [TestMethod]
    [Timeout(Unlimited, CooperativeCancellation = true)]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Handshake_CorruptedDatagrams_CompletesOrFailsCleanly(DtlsProtocols version)
    {
        int rounds = Math.Max(10, _iterations / 250);
        for (int round = 0; round < rounds; round++)
        {
            HostilePath path = new(Log);
            path.ToServer.Rewrite = Corrupting(new Random(round));
            path.ToClient.Rewrite = Corrupting(new Random(round + rounds));
            try
            {
                await using ConnectionPair pair = await ConnectAsync(
                    path.Pair,
                    version,
                    static options =>
                    {
                        options.HandshakeTimeout = TimeSpan.FromSeconds(3);
                        options.InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(50);
                    }
                );
            }
            catch (Exception error) when (error is AuthenticationException or TimeoutException)
            {
                Log.AppendLine(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Round {round} failed as it may: {error.Message}"
                    )
                );
            }
        }

        static Func<byte[], byte[]> Corrupting(Random random) =>
            datagram =>
                random.Next(4) == 0 ? Mutations.Mutate(random, datagram, [datagram]) : datagram;
    }

    // The whole handshake messages in the unencrypted DTLS 1.2 records (epoch 0), by type.
    private static Dictionary<HandshakeType, List<byte[]>> Messages(List<byte[]> datagrams)
    {
        Dictionary<HandshakeType, List<byte[]>> messages = [];
        foreach (byte[] datagram in datagrams)
        {
            ReadOnlySpan<byte> rest = datagram;
            while (rest.Length >= 13)
            {
                byte type = rest[0];
                ushort epoch = BinaryPrimitives.ReadUInt16BigEndian(rest[3..]);
                int length = BinaryPrimitives.ReadUInt16BigEndian(rest[11..]);
                if (rest.Length < 13 + length)
                {
                    break;
                }

                ReadOnlySpan<byte> record = rest.Slice(13, length);
                rest = rest[(13 + length)..];
                if (type != 22 || epoch != 0)
                {
                    continue;
                }

                while (HandshakeFragment.TryReadNext(ref record, out HandshakeFragment fragment))
                {
                    if (fragment.IsWhole)
                    {
                        if (!messages.TryGetValue(fragment.Type, out List<byte[]>? list))
                        {
                            messages[fragment.Type] = list = [];
                        }

                        list.Add(fragment.Body.ToArray());
                    }
                }
            }
        }

        return messages;
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "Any exception is a finding, reported with the input that caused it."
    )]
    private static void Fuzz(string what, List<byte[]> seeds, Action<byte[]> parse)
    {
        Random random = new(20261002);
        for (int i = 0; i < _iterations; i++)
        {
            byte[] input = Mutations.Mutate(random, seeds[random.Next(seeds.Count)], seeds);
            Exception? error = null;
            try
            {
                parse(input);
            }
            catch (Exception thrown)
            {
                error = thrown;
            }

            Assert.IsNull(error, $"{what}, iteration {i}: {Convert.ToHexString(input)}\n{error}");
        }
    }

    // The datagrams of one handshake, both directions.
    private async Task<List<byte[]>> CaptureAsync(DtlsProtocols version)
    {
        ConcurrentQueue<byte[]> seen = new();
        HostilePath path = new(Log);
        path.ToServer.Observe = seen.Enqueue;
        path.ToClient.Observe = seen.Enqueue;
        await using ConnectionPair pair = await ConnectAsync(path.Pair, version);
        return [.. seen];
    }

    private struct Discard : IRecordHandler
    {
        public readonly void OnRecord(
            ContentType type,
            RecordNumber number,
            ReadOnlySpan<byte> payload,
            int offset
        ) { }
    }
}
