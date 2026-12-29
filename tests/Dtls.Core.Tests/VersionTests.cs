using System.Collections.Concurrent;
using Dtls.Core.Crypto;

namespace Dtls.Core.Tests;

// Version and group negotiation between DTLS 1.2 and 1.3.
[TestClass]
public sealed class VersionTests(TestContext testContext) : ConnectionTest(testContext)
{
    private const DtlsProtocols Both = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;

    [TestMethod]
    [DataRow(Both, Both, DtlsProtocols.Dtls13)]
    [DataRow(DtlsProtocols.Dtls13, Both, DtlsProtocols.Dtls13)]
    [DataRow(Both, DtlsProtocols.Dtls13, DtlsProtocols.Dtls13)]
    [DataRow(DtlsProtocols.Dtls12, Both, DtlsProtocols.Dtls12)]
    [DataRow(Both, DtlsProtocols.Dtls12, DtlsProtocols.Dtls12)]
    public async Task Handshake_EnabledVersions_AgreeOnTheHighestShared(
        DtlsProtocols client,
        DtlsProtocols server,
        DtlsProtocols expected
    )
    {
        await using ConnectionPair pair = await ConnectAsync(client, server: s =>
            s.EnabledProtocols = server
        );

        Assert.AreEqual(expected, pair.Client.NegotiatedProtocol);
        AssertAgree(pair);
        await TalkAsync(pair);
    }

    // RFC 9846 section 4.3.1: the client hears at once that no version is shared. With the cookie exchange the server
    // goes on waiting, because anyone can send such a ClientHello.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)]
    [DataRow(DtlsProtocols.Dtls13, DtlsProtocols.Dtls12)]
    public async Task Handshake_NoSharedVersion_FailsBothSidesWithoutCookies(
        DtlsProtocols client,
        DtlsProtocols server
    )
    {
        (DtlsException clientError, DtlsException serverError) = await FailAsync(
            new DatagramPair(),
            client: c => c.EnabledProtocols = client,
            server: s =>
            {
                s.EnabledProtocols = server;
                s.CookieExchange = false;
            }
        );

        Assert.AreEqual(DtlsAlert.ProtocolVersion, serverError.Alert);
        Assert.AreEqual(DtlsAlert.ProtocolVersion, clientError.Alert);
        Assert.IsTrue(clientError.IsRemote);
    }

    // RFC 10024: X25519MLKEM768 is for DTLS 1.3. The cookie round trip asks for its share; without a cookie
    // the X25519 share that arrived is used, unless the client sent the hybrid one too.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls13, true, false, true, DisplayName = "asked for with the cookie")]
    [DataRow(DtlsProtocols.Dtls13, false, false, false, DisplayName = "named only")]
    [DataRow(DtlsProtocols.Dtls13, false, true, true, DisplayName = "sent at once")]
    [DataRow(DtlsProtocols.Dtls13, true, true, true, DisplayName = "sent at once, with a cookie")]
    [DataRow(DtlsProtocols.Dtls12, true, true, false, DisplayName = "server speaks DTLS 1.2")]
    public async Task Handshake_PostQuantumGroup_IsUsedWhereItCostsNoRoundTrip(
        DtlsProtocols serverVersion,
        bool cookieExchange,
        bool sendShare,
        bool expectHybrid
    )
    {
        if (!KeyExchange13.IsSupported(DtlsNamedGroup.X25519MLKem768))
        {
            Assert.Inconclusive("This platform has no ML-KEM.");
        }

        ConcurrentQueue<int> sizes = new();
        DatagramPair path = new(
            toServer: (_, datagram) =>
            {
                sizes.Enqueue(datagram.Length);
                return true;
            }
        );

        await using ConnectionPair pair = await ConnectAsync(
            path,
            Both,
            client: c => c.SendPostQuantumKeyShare = sendShare,
            server: s =>
            {
                s.EnabledProtocols = serverVersion;
                s.CookieExchange = cookieExchange;
            }
        );

        Assert.AreEqual(
            expectHybrid ? DtlsNamedGroup.X25519MLKem768 : DtlsNamedGroup.X25519,
            pair.Client.NegotiatedGroup
        );
        AssertAgree(pair);
        await TalkAsync(pair);
        Assert.IsLessThanOrEqualTo(1200, sizes.Max());
    }

    [TestMethod]
    public async Task UpdateKeysAsync_Dtls13_BothSidesKeepTalking()
    {
        await using ConnectionPair pair = await ConnectAsync(DtlsProtocols.Dtls13);

        await pair.Client.UpdateKeysAsync(Token);
        for (int i = 0; i < 3; i++)
        {
            await TalkAsync(pair);
        }
    }
}
