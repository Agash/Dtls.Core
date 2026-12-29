using System.Net;
using System.Net.Sockets;
using Dtls.Core.Handshake;
using Dtls.Core.Listening;
using Dtls.Core.Protocol;

namespace Dtls.Core.Tests;

// Many clients on one socket of this machine.
[TestClass]
public sealed class DtlsListenerTests(TestContext testContext)
    : ConnectionTest(testContext),
        IDisposable
{
    private readonly CertificatePair _certificates = new();

    public void Dispose() => _certificates.Dispose();

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, 0, true)]
    [DataRow(DtlsProtocols.Dtls13, 0, true)]
    [DataRow(DtlsProtocols.Dtls12, 8, true)]
    [DataRow(DtlsProtocols.Dtls13, 8, true)]
    [DataRow(DtlsProtocols.Dtls13, null, false)]
    public async Task AcceptConnectionAsync_ManyClients_KeepsThemApart(
        DtlsProtocols version,
        int? connectionIdLength,
        bool cookieExchange
    )
    {
        const int Clients = 24;
        await using DtlsListener listener = Listen(options =>
        {
            options.EnabledProtocols = version;
            options.ConnectionIdLength = connectionIdLength;
            options.CookieExchange = cookieExchange;
        });
        Task serving = ServeAsync();
        await Task.WhenAll(Enumerable.Range(0, Clients).Select(CallAsync));
        await serving;

        async Task CallAsync(int number)
        {
            using var transport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
            await using DtlsConnection client = await ConnectAsync(transport);
            byte[] message = [(byte)number, 1, 2, 3];
            await client.SendAsync(message, Token);
            Assert.AreSequenceEqual(message, await ReceiveAsync(client));
        }

        async Task ServeAsync()
        {
            HashSet<EndPoint> addresses = [];
            for (int i = 0; i < Clients; i++)
            {
                await using DtlsConnection server = await listener.AcceptConnectionAsync(Token);
                Assert.IsNotNull(server.RemoteEndPoint);
                Assert.IsTrue(addresses.Add(server.RemoteEndPoint));
                Assert.AreEqual(version, server.NegotiatedProtocol);
                await server.SendAsync(await ReceiveAsync(server), Token);

                // Until the client has the answer and closes.
                Assert.IsEmpty(await ReceiveAsync(server));
            }
        }
    }

    // The ClientHello takes several datagrams, which are kept until it is whole.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task AcceptConnectionAsync_FragmentedClientHello_Connects(DtlsProtocols version)
    {
        await using DtlsListener listener = Listen(options => options.EnabledProtocols = version);
        using var transport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection client = await ConnectAsync(transport, static options =>
        {
            options.MaximumDatagramSize = 256;
            options.ClientAuthenticationOptions.ApplicationProtocols =
            [
                new(new string('a', 200)),
                new(new string('b', 200)),
            ];
        });
        await using DtlsConnection server = await listener.AcceptConnectionAsync(Token);

        await CarriesAsync(client, server);
        await CarriesAsync(server, client);
    }

    // Behind a NAT that moves the client to a new port, its connection ID still names its connection.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Receive_ClientMoved_ReachesItsConnection(DtlsProtocols version)
    {
        await using DtlsListener listener = Listen(options =>
        {
            options.EnabledProtocols = version;
            options.ConnectionIdLength = 8;
        });
        await using Nat nat = new(listener.LocalEndPoint);
        using var transport = UdpDatagramTransport.Connect(nat.Inside);
        await using DtlsConnection client = await ConnectAsync(transport);
        await using DtlsConnection server = await listener.AcceptConnectionAsync(Token);
        await CarriesAsync(client, server);

        nat.Rebind();
        await CarriesAsync(client, server);
        await Log.WaitForAsync("The peer moved to " + nat.Outside, Token);

        Assert.AreEqual(nat.Outside, server.RemoteEndPoint);
        await CarriesAsync(server, client);
    }

    // RFC 9147 section 5.11: a client that has lost its connection makes another one from the same port.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task AcceptConnectionAsync_ClientStartsOver_ReplacesItsConnection(
        DtlsProtocols version
    )
    {
        await using DtlsListener listener = Listen(options => options.EnabledProtocols = version);
        IPEndPoint address = Loopback.At(Loopback.FreePort());
        using var lost = UdpDatagramTransport.Connect(listener.LocalEndPoint, address);
        await using DtlsConnection firstClient = await ConnectAsync(lost);
        await using DtlsConnection first = await listener.AcceptConnectionAsync(Token);
        await CarriesAsync(firstClient, first);

        // The first client is gone without a word.
        lost.Socket.Dispose();
        using var transport = UdpDatagramTransport.Connect(listener.LocalEndPoint, address);
        await using DtlsConnection client = await ConnectAsync(transport);
        await using DtlsConnection second = await listener.AcceptConnectionAsync(Token);

        await CarriesAsync(client, second);
        await CarriesAsync(second, client);
        _ = await Assert.ThrowsExactlyAsync<IOException>(() => ReceiveAsync(first));
    }

    // Anyone can send a ClientHello from any address: without a cookie of this server for that address no handshake
    // starts.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Receive_ClientHellosWithoutItsCookie_StartNothing(DtlsProtocols version)
    {
        using AssociationPair elsewhere = new(version);
        elsewhere.Connect();
        await using DtlsListener listener = Listen(options => options.EnabledProtocols = version);
        using Socket attacker = Loopback.Bind();
        byte[] buffer = new byte[2048];

        // The first ClientHello is answered with a cookie. The second, which may take more than one datagram, has the
        // cookie of another server.
        byte[] first = elsewhere.Client.Sent[0];
        byte[][] second =
        [
            .. elsewhere
                .Client.Sent.Skip(1)
                .TakeWhile(static d => DatagramPeek.IsClientHello(d, out _)),
        ];
        for (int i = 0; i < 50; i++)
        {
            await AskAsync(first);
            await AskAsync(second);
        }

        Assert.DoesNotContain("starting as the Server", Log.ToString());
        using var transport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection client = await ConnectAsync(transport);
        await using DtlsConnection server = await listener.AcceptConnectionAsync(Token);
        await CarriesAsync(client, server);

        async Task AskAsync(params byte[][] datagrams)
        {
            foreach (byte[] datagram in datagrams)
            {
                _ = await attacker.SendToAsync(datagram, listener.LocalEndPoint, Token);
            }

            SocketReceiveFromResult answer = await attacker.ReceiveFromAsync(
                buffer,
                listener.LocalEndPoint,
                Token
            );
            Assert.IsLessThan(datagrams.Sum(static d => d.Length), answer.ReceivedBytes);
        }
    }

    // Whatever strangers send, also with a client's connection ID on it, the clients are served.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Receive_HostileDatagrams_ServesItsClients(DtlsProtocols version)
    {
        await using DtlsListener listener = Listen(options =>
        {
            options.EnabledProtocols = version;
            options.ConnectionIdLength = 8;
        });
        await using Nat nat = new(listener.LocalEndPoint);
        using var transport = UdpDatagramTransport.Connect(nat.Inside);
        await using DtlsConnection client = await ConnectAsync(transport);
        await using DtlsConnection server = await listener.AcceptConnectionAsync(Token);
        await CarriesAsync(client, server);

        using AssociationPair elsewhere = new(version);
        elsewhere.Connect();
        byte[][] seeds = [.. elsewhere.Client.Sent, nat.Captured];
        Random random = new(11);
        using Socket attacker = Loopback.Bind();
        for (int i = 0; i < 3000; i++)
        {
            byte[] datagram = Mutations.Mutate(random, seeds[i % seeds.Length], seeds);
            _ = await attacker.SendToAsync(datagram, listener.LocalEndPoint, Token);

            // As many as the socket's buffer holds; the system drops the rest before the listener sees them.
            if (i % 40 == 39)
            {
                await CarriesAsync(client, server);
                await CarriesAsync(server, client);
            }
        }

        using var nextTransport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection next = await ConnectAsync(nextTransport);
        await using DtlsConnection nextServer = await listener.AcceptConnectionAsync(Token);
        await CarriesAsync(next, nextServer);
    }

    [TestMethod]
    public async Task AcceptConnectionAsync_BacklogFull_ServesTheNextClientLater()
    {
        await using DtlsListener listener = Listen(static _ => { }, backlog: 1);
        using var firstTransport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        using var secondTransport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection firstClient = await ConnectAsync(firstTransport);

        Task<DtlsConnection> connecting = ConnectAsync(secondTransport, static options =>
            options.InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100)
        );
        await Log.WaitForAsync("too many connections are waiting", Token);
        await using DtlsConnection first = await listener.AcceptConnectionAsync(Token);
        await using DtlsConnection second = await listener.AcceptConnectionAsync(Token);
        await using DtlsConnection secondClient = await connecting;

        await CarriesAsync(firstClient, first);
        await CarriesAsync(secondClient, second);
    }

    [TestMethod]
    public async Task AcceptConnectionAsync_HandshakeFails_WaitsForTheNextClient()
    {
        await using DtlsListener listener = Listen(static options =>
            options.EnabledProtocols = DtlsProtocols.Dtls12
        );
        using var refusedTransport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        _ = await Assert.ThrowsAsync<Exception>(() =>
            ConnectAsync(refusedTransport, static options =>
                options.ClientAuthenticationOptions.RemoteCertificateValidationCallback = static (
                    _,
                    _,
                    _,
                    _
                ) => false
            )
        );
        await Log.WaitForAsync("The handshake with ", Token);

        using var transport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection client = await ConnectAsync(transport);
        await using DtlsConnection server = await listener.AcceptConnectionAsync(Token);
        Assert.AreEqual(transport.Socket.LocalEndPoint, server.RemoteEndPoint);
    }

    [TestMethod]
    public async Task ConnectionOptions_Changed_ServeNewConnections()
    {
        await using DtlsListener listener = Listen(static _ => { });
        using CertificatePair renewed = new();
        using var before = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection first = await ConnectAsync(before);
        await using DtlsConnection firstServer = await listener.AcceptConnectionAsync(Token);

        DtlsServerConnectionOptions options = _certificates.ServerOptions();
        options.ServerAuthenticationOptions.ServerCertificate = renewed.Server;
        options.LoggerFactory = Log;
        listener.ConnectionOptions = options;
        using var after = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection second = await ConnectAsync(after, clientOptions =>
            clientOptions.ClientAuthenticationOptions.RemoteCertificateValidationCallback = (
                _,
                certificate,
                _,
                _
            ) => certificate?.GetCertHashString() == renewed.Server.Thumbprint
        );
        await using DtlsConnection secondServer = await listener.AcceptConnectionAsync(Token);

        await CarriesAsync(first, firstServer);
    }

    // Accepted connections outlive the listener, and the port is free after the last.
    [TestMethod]
    public async Task DisposeAsync_AcceptedConnections_GoOn()
    {
        DtlsListener listener = Listen(static _ => { });
        using var transport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection client = await ConnectAsync(transport);
        DtlsConnection server = await listener.AcceptConnectionAsync(Token);
        Task<DtlsConnection> waiting = listener.AcceptConnectionAsync(Token).AsTask();

        await listener.DisposeAsync();

        _ = await Assert.ThrowsExactlyAsync<ObjectDisposedException>(() => waiting);
        await CarriesAsync(client, server);
        await CarriesAsync(server, client);
        await server.DisposeAsync();
        await listener.Completion.WaitAsync(Token);
        using Socket next = Loopback.Bind(listener.LocalEndPoint.Port);
    }

    [TestMethod]
    [DataRow(1)]
    [DataRow(3)]
    public void Listen_ConnectionIdsTooShortToTellClientsApart_Throws(int length) =>
        Assert.ThrowsExactly<ArgumentException>(() =>
            Listen(options => options.ConnectionIdLength = length)
        );

    // RFC 6347 section 4.2.1: a cookie is good for one address and a few minutes.
    [TestMethod]
    public void Cookie_OtherAddressOrTooOld_IsRefused()
    {
        ManualTimeProvider time = new();
        using AssociationPair pair = new(DtlsProtocols.Dtls12);
        pair.Client.Association.Start();
        pair.Pump();
        Assert.IsTrue(
            HelloDatagram.TryRead(
                pair.Client.Sent[0],
                HandshakeType.ClientHello,
                out ReadOnlySpan<byte> body
            )
        );
        var hello = ClientHello.Decode(body);
        CookieSecrets secrets = new(time);
        CookieProtector here = new(secrets, new byte[] { 1, 2 });
        CookieProtector there = new(secrets, new byte[] { 1, 3 });
        ClientHello returned = hello with { Cookie = here.ForVerifyRequest(hello) };

        Assert.IsTrue(here.IsValid(returned));
        Assert.IsFalse(there.IsValid(returned));
        time.Advance(TimeSpan.FromMinutes(3));
        Assert.IsTrue(here.IsValid(returned), "The key before the present one still opens it.");
        time.Advance(TimeSpan.FromMinutes(3));
        Assert.IsFalse(here.IsValid(returned));
    }

    // A listener peeks into what anyone sends.
    [TestMethod]
    public void DatagramPeek_AnyDatagram_ReadsWithinIt()
    {
        using AssociationPair pair = new(DtlsProtocols.Dtls13);
        pair.Connect();
        Random random = new(7);
        byte[][] seeds = [.. pair.Client.Sent];
        for (int i = 0; i < 20_000; i++)
        {
            byte[] datagram = Mutations.Mutate(random, seeds[i % seeds.Length], seeds);
            ReadOnlySpan<byte> cut = datagram.AsSpan(0, random.Next(datagram.Length + 1));
            _ = DatagramPeek.ConnectionId(cut, 8);
            if (!DatagramPeek.IsClientHello(cut, out ReadOnlySpan<byte> clientRandom))
            {
                Assert.IsTrue(clientRandom.IsEmpty);
            }
        }
    }

    private DtlsListener Listen(Action<DtlsServerConnectionOptions> configure, int backlog = 512)
    {
        DtlsServerConnectionOptions options = _certificates.ServerOptions();
        options.LoggerFactory = Log;
        configure(options);
        return DtlsListener.Listen(
            new DtlsListenerOptions
            {
                ListenEndPoint = Loopback.At(0),
                ConnectionOptions = options,
                Backlog = backlog,
            }
        );
    }

    private async Task<DtlsConnection> ConnectAsync(
        IDatagramTransport transport,
        Action<DtlsClientConnectionOptions>? configure = null
    )
    {
        DtlsClientConnectionOptions options = _certificates.ClientOptions();
        options.LoggerFactory = Log;
        configure?.Invoke(options);
        return await DtlsConnection.ConnectAsync(transport, options, Token);
    }
}
