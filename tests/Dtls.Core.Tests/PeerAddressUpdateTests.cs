using System.Net;
using System.Net.Sockets;

namespace Dtls.Core.Tests;

// RFC 9146 section 6 over real loopback sockets: the client sits behind a NAT that rebinds to a new port and
// forgets the old one, so the server's answers reach the client only if the server follows it. The server
// follows once a return routability check (RFC 9853) shows the new address answers, or
// at once when the application validates addresses itself.
[TestClass]
public sealed class PeerAddressUpdateTests(TestContext testContext) : ConnectionTest(testContext)
{
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, DtlsPeerAddressValidation.ReturnRoutabilityCheck)]
    [DataRow(DtlsProtocols.Dtls13, DtlsPeerAddressValidation.ReturnRoutabilityCheck)]
    [DataRow(DtlsProtocols.Dtls12, DtlsPeerAddressValidation.BasicReturnRoutabilityCheck)]
    [DataRow(DtlsProtocols.Dtls13, DtlsPeerAddressValidation.BasicReturnRoutabilityCheck)]
    [DataRow(DtlsProtocols.Dtls12, DtlsPeerAddressValidation.Application)]
    [DataRow(DtlsProtocols.Dtls13, DtlsPeerAddressValidation.Application)]
    public async Task NatRebinding_ServerFollowsTheClient(
        DtlsProtocols version,
        DtlsPeerAddressValidation validation
    )
    {
        await using NatPath path = new();
        await using ConnectionPair pair = await ConnectAsync(path, version, 8, validation);
        await TalkAsync(pair);

        path.Nat.Rebind();
        await CarriesAsync(pair.Client, pair.Server);
        await Log.WaitForAsync("The peer moved to " + path.Nat.Outside, Token);
        Assert.AreEqual(path.Nat.Outside, path.Server.RemoteEndPoint);
        await CarriesAsync(pair.Server, pair.Client);

        // An old record replayed from elsewhere authenticates but is not newer: the server stays put.
        using Socket attacker = Loopback.Bind();
        _ = await attacker.SendToAsync(path.Nat.Captured, path.ServerAddress, Token);
        await CarriesAsync(pair.Client, pair.Server);
        Assert.AreEqual(path.Nat.Outside, path.Server.RemoteEndPoint);
        await CarriesAsync(pair.Server, pair.Client);
    }

    // RFC 9853 section 8.1.2: an attacker on the path diverts a genuine, newer record and sends it from an address of
    // its own. The client still answers at its address, so the server stays with it.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task DivertedRecord_WhileTheClientIsAtItsAddress_IsNotFollowed(
        DtlsProtocols version
    )
    {
        await using NatPath path = new();
        await using ConnectionPair pair = await ConnectAsync(
            path,
            version,
            8,
            DtlsPeerAddressValidation.ReturnRoutabilityCheck
        );
        await CarriesAsync(pair.Client, pair.Server);
        IPEndPoint home = path.Nat.Outside;

        Task<byte[]> diverted = path.Nat.DivertNextAsync();
        await pair.Client.SendAsync(new byte[] { 1, 2, 3 }, Token);
        using Socket attacker = Loopback.Bind();
        _ = await attacker.SendToAsync(await diverted.WaitAsync(Token), path.ServerAddress, Token);

        Assert.HasCount(3, await ReceiveAsync(pair.Server));
        await Log.WaitForAsync("still at its old address", Token);
        await TalkAsync(pair);
        Assert.AreEqual(home, path.Server.RemoteEndPoint);
    }

    // Without connection IDs nothing identifies the peer apart from its address, so nothing is followed.
    [TestMethod]
    public async Task WithoutConnectionIds_ServerStaysOnTheFirstAddress()
    {
        await using NatPath path = new();
        await using ConnectionPair pair = await ConnectAsync(
            path,
            DtlsProtocols.Dtls13,
            connectionIdLength: null,
            DtlsPeerAddressValidation.ReturnRoutabilityCheck
        );
        IPEndPoint first = path.Nat.Outside;

        path.Nat.Rebind();
        await CarriesAsync(pair.Client, pair.Server);

        Assert.AreEqual(first, path.Server.RemoteEndPoint);
    }

    private Task<ConnectionPair> ConnectAsync(
        NatPath path,
        DtlsProtocols version,
        int? connectionIdLength,
        DtlsPeerAddressValidation validation
    ) => ConnectAsync(path.Client, path.Server, version, options =>
        {
            options.ConnectionIdLength = connectionIdLength;
            options.PeerAddressValidation = validation;
        });

    // A server on a socket of its own and a client that reaches it through a NAT.
    private sealed class NatPath : IAsyncDisposable
    {
        private readonly Socket _serverSocket = Loopback.Bind();

        public NatPath()
        {
            ServerAddress = Loopback.Address(_serverSocket);
            Nat = new Nat(ServerAddress);
            Server = UdpDatagramTransport.FromBoundSocket(
                _serverSocket,
                Nat.Outside,
                ownsSocket: false
            );
            Client = UdpDatagramTransport.Connect(Nat.Inside);
        }

        public IPEndPoint ServerAddress { get; }

        public Nat Nat { get; }

        public UdpDatagramTransport Server { get; }

        public UdpDatagramTransport Client { get; }

        public async ValueTask DisposeAsync()
        {
            Client.Dispose();
            Server.Dispose();
            _serverSocket.Dispose();
            await Nat.DisposeAsync();
        }
    }
}
