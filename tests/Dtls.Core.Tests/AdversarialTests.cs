using System.Collections.Concurrent;
using System.Security.Authentication;
using Dtls.Core.Handshake;

namespace Dtls.Core.Tests;

// What a hostile or broken path can do to a connection: lose, reorder, repeat, corrupt and forge
// datagrams. Every case must end either in a working connection or a defined failure, never in a
// crash or a silently broken state.
[TestClass]
public sealed class AdversarialTests(TestContext testContext) : ConnectionTest(testContext)
{
    // RFC 9325 section 3.5 and RFC 5746 section 3.6: a ClientHello without renegotiation_info (or its
    // SCSV) gets a ServerHello without it, and a DTLS 1.2 client refuses a server that does not
    // acknowledge it, before anything else of the handshake is checked.
    [TestMethod]
    public async Task RenegotiationInfo_NotAcknowledged_FailsTheDtls12Handshake()
    {
        bool serverHelloWithout = false;
        HostilePath path = new(Log);
        path.ToServer.Rewrite = static datagram =>
            HelloDatagram.Rewrite(datagram, static hello =>
                hello with
                {
                    Extensions = Without(hello.Extensions),
                }
            );
        path.ToClient.Observe = datagram =>
            serverHelloWithout |=
                HelloDatagram.TryRead(
                    datagram,
                    HandshakeType.ServerHello,
                    out ReadOnlySpan<byte> body
                ) && !ServerHello.Decode(body).Extensions.Contains(ExtensionType.RenegotiationInfo);

        (DtlsException client, _) = await FailAsync(path.Pair, static o =>
            o.EnabledProtocols = DtlsProtocols.Dtls12
        );

        Assert.Contains("renegotiation_info", client.Message);
        Assert.IsTrue(
            serverHelloWithout,
            "the server answered no extension the client did not send"
        );

        static Extensions Without(Extensions extensions)
        {
            Extensions kept = new();
            foreach (
                ushort type in extensions.Types.Where(static t =>
                    t != ExtensionType.RenegotiationInfo
                )
            )
            {
                _ = extensions.TryGet(type, out ReadOnlySpan<byte> data);
                _ = kept.Add(type, data);
            }

            return kept;
        }
    }

    // Every real datagram arrives, followed by mutated copies: flipped bits, truncations, extensions and random bytes,
    // as an attacker off the path or a duplicating network produces them. None may end the handshake.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls13, 1)]
    [DataRow(DtlsProtocols.Dtls13, 2)]
    [DataRow(DtlsProtocols.Dtls12, 3)]
    [DataRow(DtlsProtocols.Dtls12, 4)]
    public async Task Handshake_WithForgedCopiesOfEveryDatagram_StillCompletes(
        DtlsProtocols version,
        int seed
    )
    {
        HostilePath path = new(Log);
        path.ToServer.Forge = Mutating(seed, 3);
        path.ToClient.Forge = Mutating(seed + 100, 3);

        await using ConnectionPair pair = await ConnectAsync(path, version);

        await TalkAsync(pair);
        await TalkAsync(pair);
    }

    // A forgery that arrives before the genuine message cannot be told from it: the unencrypted handshake is
    // authenticated only by the Finished messages. Such a handshake may fail, but only as a handshake failure or a
    // timeout, never with anything else.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls13, 7)]
    [DataRow(DtlsProtocols.Dtls13, 8)]
    [DataRow(DtlsProtocols.Dtls12, 9)]
    [DataRow(DtlsProtocols.Dtls12, 10)]
    public async Task Handshake_WithForgeriesArrivingFirst_SucceedsOrFailsCleanly(
        DtlsProtocols version,
        int seed
    )
    {
        HostilePath path = new(Log);
        path.ToServer.Forge = Mutating(seed, 2);
        path.ToClient.Forge = Mutating(seed + 100, 2);
        path.ToServer.ForgeriesFirst = true;
        path.ToClient.ForgeriesFirst = true;

        try
        {
            await using ConnectionPair pair = await ConnectAsync(path, version, static o =>
                o.HandshakeTimeout = TimeSpan.FromSeconds(3)
            );
        }
        catch (Exception error) when (error is AuthenticationException or TimeoutException)
        {
            Log.AppendLine($"The forged handshake failed as it may: {error.Message}");
        }
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls13, 5)]
    [DataRow(DtlsProtocols.Dtls12, 6)]
    public async Task Connected_ThousandsOfForgedDatagrams_ChangeNothing(
        DtlsProtocols version,
        int seed
    )
    {
        ConcurrentQueue<byte[]> seen = new();
        HostilePath path = new(Log);
        path.ToServer.Observe = seen.Enqueue;
        path.ToClient.Observe = seen.Enqueue;
        await using ConnectionPair pair = await ConnectAsync(path, version);
        byte[][] samples = [.. seen];

        Random random = new(seed);
        for (int i = 0; i < 2000; i++)
        {
            byte[] forged = Mutations.Mutate(random, samples[random.Next(samples.Length)], samples);
            (i % 2 == 0 ? path.ToServer : path.ToClient).Deliver(forged);
        }

        await TalkAsync(pair);
        await TalkAsync(pair);
    }

    // A blind attacker's single datagram: were unprotected records replay-checked, its sequence number would make every
    // genuine record after it look old.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Handshake_ForgedPlaintextRecordWithAHighSequenceNumber_DoesNotBlockIt(
        DtlsProtocols version
    )
    {
        byte[] forged = [22, 0xFE, 0xFD, 0, 0, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 1, 0];
        HostilePath path = new(Log);
        path.ToServer.Deliver(forged);
        path.ToClient.Deliver(forged);

        await using ConnectionPair pair = await ConnectAsync(path, version);

        await TalkAsync(pair);
    }

    // RFC 9147 section 7.1: a flight that arrives with a gap is acknowledged at once, so the peer resends
    // only the missing records instead of waiting out its timer and resending the flight. Small datagrams
    // spread the server's encrypted flight over several; the first of them is lost.
    [TestMethod]
    public async Task Dtls13_FlightWithAGap_IsAcknowledgedAtOnce()
    {
        HostilePath path = new(Log);

        // A datagram that holds only DTLS 1.3 ciphertext: unified headers, 001xxxxx (RFC 9147 section 4).
        path.ToClient.DropFirst(static datagram =>
            datagram.Length > 0 && (datagram[0] & 0xE0) == 0x20
        );

        await using ConnectionPair pair = await ConnectAsync(path, DtlsProtocols.Dtls13, static o =>
            o.MaximumDatagramSize = 256
        );

        Assert.Contains("arrived out of order", Log.ToString());
        await TalkAsync(pair);
    }

    // Forges mutated copies of each datagram, the same ones for the same seed.
    private static Func<byte[], byte[][]> Mutating(int seed, int count)
    {
        Random random = new(seed);
        return datagram =>
            [
                .. Enumerable
                    .Range(0, count)
                    .Select(_ => Mutations.Mutate(random, datagram, [datagram])),
            ];
    }

    private Task<ConnectionPair> ConnectAsync(
        HostilePath path,
        DtlsProtocols version,
        Action<DtlsConnectionOptions>? both = null
    ) => ConnectAsync(path.Pair, version, options =>
        {
            options.InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100);
            both?.Invoke(options);
        });
}
