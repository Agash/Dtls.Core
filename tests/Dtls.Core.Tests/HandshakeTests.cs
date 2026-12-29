using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace Dtls.Core.Tests;

[TestClass]
public sealed class HandshakeTests(TestContext testContext) : ConnectionTest(testContext)
{
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256, true)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256, false)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP384, true)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.Rsa2048, true)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP256, true)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP256, false)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP384, false)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.Rsa2048, true)]
    public async Task Handshake_WebRtcPeers_AgreeOnKeysAndCarryData(
        DtlsProtocols version,
        DtlsKeyType keyType,
        bool cookieExchange
    )
    {
        await using ConnectionPair pair = await ConnectAsync(
            version,
            server: s => s.CookieExchange = cookieExchange,
            keyType: keyType
        );

        Assert.AreEqual(version, pair.Client.NegotiatedProtocol);
        AssertAgree(pair);
        await TalkAsync(pair);
    }

    // The path loses the first datagram in both directions and two of every five after that, so each side has to
    // retransmit and to answer retransmissions. No flight is a multiple of five datagrams long, which would lose the same
    // fragment every time.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Handshake_OverALossyPath_Completes(DtlsProtocols version)
    {
        DatagramPair path = new(
            toServer: static (i, _) => i != 0 && i % 5 is not (1 or 3),
            toClient: static (i, _) => i != 0 && i % 5 is not (2 or 4)
        );

        await using ConnectionPair pair = await ConnectAsync(path, version, static o =>
            o.InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100)
        );

        AssertAgree(pair);
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Handshake_SmallDatagrams_FragmentsTheFlights(DtlsProtocols version)
    {
        ConcurrentQueue<int> sizes = new();
        DatagramPair path = new(toServer: (_, d) => Track(d), toClient: (_, d) => Track(d));

        await using ConnectionPair pair = await ConnectAsync(
            path,
            version,
            static o => o.MaximumDatagramSize = 256,
            keyType: DtlsKeyType.Rsa2048
        );

        AssertAgree(pair);
        await TalkAsync(pair);
        Assert.IsLessThanOrEqualTo(256, sizes.Max());

        bool Track(byte[] datagram)
        {
            sizes.Enqueue(datagram.Length);
            return true;
        }
    }

    // RFC 9147 section 4.4: a flight the path refuses as too large goes again in fragments at once.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Handshake_PathRefusesFullDatagrams_FragmentsAtOnce(DtlsProtocols version)
    {
        DatagramPair path = new();
        path.Client.Carries = path.Server.Carries = 600;

        await using ConnectionPair pair = await ConnectAsync(
            path,
            version,
            static o => o.InitialRetransmissionTimeout = TimeSpan.FromMinutes(1),
            keyType: DtlsKeyType.Rsa2048
        );

        AssertAgree(pair);
        await TalkAsync(pair);
        Assert.AreEqual(548, pair.Server.MaximumDatagramSize);
    }

    [TestMethod]
    public async Task Handshake_WrongFingerprint_FailsBothSides()
    {
        using X509Certificate2 impostor = DtlsCertificates.CreateSelfSigned();

        (DtlsException client, DtlsException server) = await FailAsync(
            new DatagramPair(),
            client: c =>
                c.ClientAuthenticationOptions.RemoteCertificateValidationCallback = DtlsFingerprint
                    .Compute(impostor)
                    .CreateValidationCallback()
        );

        Assert.AreEqual(DtlsAlert.BadCertificate, client.Alert);
        Assert.IsFalse(client.IsRemote);
        Assert.AreEqual(DtlsAlert.BadCertificate, server.Alert);
        Assert.IsTrue(server.IsRemote);
    }

    [TestMethod]
    public async Task Handshake_NoCommonSrtpProfile_Fails()
    {
        (DtlsException client, DtlsException server) = await FailAsync(
            new DatagramPair(),
            client: static c =>
                c.SrtpProtectionProfiles = [SrtpProtectionProfile.Aes128CmHmacSha132]
        );

        Assert.AreEqual(DtlsAlert.HandshakeFailure, server.Alert);
        Assert.IsTrue(client.IsRemote);
    }

    [TestMethod]
    public async Task Handshake_NoPeer_TimesOut()
    {
        using CertificatePair certificates = new();
        DatagramPair path = new();
        DtlsClientConnectionOptions options = certificates.ClientOptions();
        options.HandshakeTimeout = TimeSpan.FromMilliseconds(500);
        options.InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100);

        _ = await Assert.ThrowsExactlyAsync<TimeoutException>(() =>
            DtlsConnection.ConnectAsync(path.Client, options, Token).AsTask()
        );
        Assert.IsGreaterThan(1, path.Client.Sent);
    }

    // The first ClientHello is refused by the host, which on a connected socket is reported to the sender.
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task Handshake_PeerNotListeningYet_ConnectsOnceItIs(bool connectedSocket)
    {
        using CertificatePair certificates = new();
        IPEndPoint address = Loopback.At(Loopback.FreePort());
        using UdpDatagramTransport clientSide = connectedSocket
            ? UdpDatagramTransport.Connect(address)
            : UdpDatagramTransport.Bind(address);
        DtlsClientConnectionOptions options = certificates.ClientOptions();
        options.LoggerFactory = Log;
        options.InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100);

        Task<DtlsConnection> connecting = DtlsConnection
            .ConnectAsync(clientSide, options, Token)
            .AsTask();
        await Log.WaitForAsync("No answer to the last flight", Token);
        await using var listener = DtlsListener.Listen(
            new DtlsListenerOptions
            {
                ListenEndPoint = address,
                ConnectionOptions = certificates.ServerOptions(),
            }
        );
        await using DtlsConnection server = await listener.AcceptConnectionAsync(Token);
        await using DtlsConnection client = await connecting;

        await CarriesAsync(client, server);
        await CarriesAsync(server, client);
        Assert.AreEqual(address, clientSide.RemoteEndPoint);
    }

    [TestMethod]
    public async Task Handshake_Cancelled_Throws()
    {
        using CertificatePair certificates = new();
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Token);
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        DatagramPair path = new(toServer: (_, _) => !started.TrySetResult());

        Task connecting = DtlsConnection
            .ConnectAsync(path.Client, certificates.ClientOptions(), cancel.Token)
            .AsTask();
        await started.Task.WaitAsync(Token);
        await cancel.CancelAsync();

        _ = await Assert.ThrowsAsync<OperationCanceledException>(() => connecting);
    }

    // RFC 5246 section 7.2.1: a DTLS 1.2 close_notify closes both directions. RFC 9846 section 6.1:
    // a DTLS 1.3 close_notify closes only the sender's writing, so the other side may go on sending.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task CloseAsync_ByThePeer_EndsReceiving(DtlsProtocols version)
    {
        await using ConnectionPair pair = await ConnectAsync(version);

        await pair.Client.SendAsync(new byte[] { 7 }, Token);
        await pair.Client.CloseAsync(Token);

        Assert.HasCount(1, await ReceiveAsync(pair.Server));
        Assert.IsEmpty(await ReceiveAsync(pair.Server));
        if (version == DtlsProtocols.Dtls12)
        {
            Assert.IsTrue((await RefusesToSendAsync(pair.Server)).IsRemote);
        }
        else
        {
            await pair.Server.SendAsync(new byte[] { 1 }, Token);
        }
    }

    [TestMethod]
    public async Task ShutdownAsync_Dtls13_PeerKeepsSendingUntilItShutsDown()
    {
        await using ConnectionPair pair = await ConnectAsync(DtlsProtocols.Dtls13);

        await pair.Client.SendAsync(new byte[] { 7 }, Token);
        await pair.Client.ShutdownAsync(Token);

        Assert.HasCount(1, await ReceiveAsync(pair.Server));
        Assert.IsEmpty(await ReceiveAsync(pair.Server));
        Assert.IsFalse((await RefusesToSendAsync(pair.Client)).IsRemote);

        await pair.Server.SendAsync(new byte[] { 1, 2 }, Token);
        Assert.HasCount(2, await ReceiveAsync(pair.Client));

        await pair.Server.ShutdownAsync(Token);
        Assert.IsEmpty(await ReceiveAsync(pair.Client));
        _ = await RefusesToSendAsync(pair.Server);
    }

    [TestMethod]
    public async Task ShutdownAsync_Dtls12_ClosesBothDirections()
    {
        await using ConnectionPair pair = await ConnectAsync(DtlsProtocols.Dtls12);

        await pair.Client.ShutdownAsync(Token);

        Assert.IsEmpty(await ReceiveAsync(pair.Server));
        Assert.IsTrue((await RefusesToSendAsync(pair.Server)).IsRemote);
        Assert.IsEmpty(await ReceiveAsync(pair.Client));
    }

    // A datagram that is still going out, as the end of the handshake may be, is not overtaken.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task SendAsync_WhileADatagramIsGoingOut_KeepsTheOrder(DtlsProtocols version)
    {
        DatagramPair path = new();
        await using ConnectionPair pair = await ConnectAsync(path, version);
        TaskCompletionSource leaving = new();
        path.Client.Hold = leaving.Task;
        Task first = pair.Client.SendAsync(new byte[] { 1 }, Token).AsTask();
        path.Client.Hold = Task.CompletedTask;
        Task second = pair.Client.SendAsync(new byte[] { 2 }, Token).AsTask();
        leaving.SetResult();
        await Task.WhenAll(first, second);

        Assert.AreSequenceEqual(new byte[] { 1 }, await ReceiveAsync(pair.Server));
        Assert.AreSequenceEqual(new byte[] { 2 }, await ReceiveAsync(pair.Server));
    }

    [TestMethod]
    public async Task ExportKeyingMaterial_ReservedLabel_Throws()
    {
        await using ConnectionPair pair = await ConnectAsync(DtlsProtocols.Dtls12);

        _ = Assert.ThrowsExactly<ArgumentException>(() =>
            pair.Client.ExportKeyingMaterial("master secret", new byte[16])
        );
    }

    private Task<DtlsException> RefusesToSendAsync(DtlsConnection connection) =>
        Assert.ThrowsExactlyAsync<DtlsException>(() =>
            connection.SendAsync(new byte[] { 1 }, Token).AsTask()
        );
}
