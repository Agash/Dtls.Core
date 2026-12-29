using System.Collections.Concurrent;

namespace Dtls.Core.Tests;

// Connection IDs (RFC 9146, RFC 9147 section 9) and record size limits (RFC 8449).
[TestClass]
public sealed class ConnectionIdTests(TestContext testContext) : ConnectionTest(testContext)
{
    private readonly ConcurrentQueue<byte[]> _toServer = new();
    private volatile bool _silent;

    // Both ask for one: each side's protected records carry the CID the other asked for, which shows on
    // the wire as tls12_cid records (DTLS 1.2) or the unified header's C bit (DTLS 1.3).
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task BothAskForConnectionIds_RecordsCarryThem(DtlsProtocols version)
    {
        await using ConnectionPair pair = await ConnectWithIdsAsync(version);

        Assert.HasCount(8, pair.Client.LocalConnectionId);
        Assert.HasCount(8, pair.Server.LocalConnectionId);
        AssertSame(pair.Client.LocalConnectionId, pair.Server.RemoteConnectionId);
        AssertSame(pair.Server.LocalConnectionId, pair.Client.RemoteConnectionId);
        byte[] datagram = await LastToServerAsync(pair);
        await CarriesAsync(pair.Server, pair.Client);

        if (version == DtlsProtocols.Dtls12)
        {
            Assert.AreEqual(25, datagram[0], "tls12_cid");
            AssertSame(pair.Server.LocalConnectionId, datagram.AsMemory(11, 8));
        }
        else
        {
            Assert.AreEqual(0x10, datagram[0] & 0x10, "the C bit");
            AssertSame(pair.Server.LocalConnectionId, datagram.AsMemory(1, 8));
        }
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task ClientDoesNotOffer_NoConnectionIds(DtlsProtocols version)
    {
        await using ConnectionPair pair = await ConnectAsync(
            version,
            client: static c => c.ConnectionIdLength = null,
            server: static s => s.ConnectionIdLength = 8
        );

        Assert.HasCount(0, pair.Client.RemoteConnectionId);
        Assert.HasCount(0, pair.Server.RemoteConnectionId);
        await TalkAsync(pair);
    }

    // RFC 9146 section 3: an empty CID asks for none but still sends the peer's.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task OneSideAsksForNone_OnlyTheOtherDirectionCarriesOne(DtlsProtocols version)
    {
        await using ConnectionPair pair = await ConnectAsync(
            version,
            client: static c => c.ConnectionIdLength = 0,
            server: static s => s.ConnectionIdLength = 4
        );

        Assert.HasCount(4, pair.Client.RemoteConnectionId, "the client sends the server's");
        Assert.HasCount(0, pair.Server.RemoteConnectionId, "the server sends none");
        await TalkAsync(pair);
    }

    // A record whose CID is not the receiver's is dropped.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, 11)]
    [DataRow(DtlsProtocols.Dtls13, 1)]
    public async Task WrongConnectionId_IsDropped(DtlsProtocols version, int cidAt)
    {
        DatagramPair path = Recording();
        await using ConnectionPair pair = await ConnectAsync(path, version, AskForIds);

        byte[] forged = await LastToServerAsync(pair);
        forged[cidAt] ^= 0xFF;
        long before = pair.Server.Statistics.RecordsDropped;
        path.Client.Inject(forged);
        await CarriesAsync(pair.Client, pair.Server);

        Assert.IsGreaterThan(before, pair.Server.Statistics.RecordsDropped);
    }

    // RFC 8449: the server's limit reaches the client, which keeps its protected records within it.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, 256)]
    [DataRow(DtlsProtocols.Dtls13, 255)]
    public async Task RecordSizeLimit_BoundsWhatThePeerSends(DtlsProtocols version, int maximum)
    {
        await using ConnectionPair pair = await ConnectAsync(version, server: static s =>
            s.RecordSizeLimit = 256
        );

        Assert.AreEqual(256, pair.Client.PeerRecordSizeLimit);
        Assert.AreEqual(maximum, pair.Client.MaximumApplicationDataSize);
        await TalkAsync(pair);
    }

    // RFC 9147 section 9: NewConnectionId gives spares, used in order when this side moves to one.
    [TestMethod]
    public async Task IssuedSpares_ThePeerSwitchesToThemInOrder()
    {
        await using ConnectionPair pair = await ConnectWithIdsAsync(DtlsProtocols.Dtls13);
        byte[] first = pair.Client.RemoteConnectionId.ToArray();
        await pair.Server.IssueConnectionIdsAsync(3, cancellationToken: Token);
        await CarriesAsync(pair.Server, pair.Client);
        Assert.AreEqual(3, pair.Client.SpareConnectionIds);

        Assert.IsTrue(pair.Client.TryUseNextConnectionId());

        ReadOnlyMemory<byte> next = pair.Client.RemoteConnectionId;
        Assert.AreNotSequenceEqual(first, next.ToArray());
        AssertSame(next, (await LastToServerAsync(pair)).AsMemory(1, 8));
        Assert.AreEqual(2, pair.Client.SpareConnectionIds);
    }

    [TestMethod]
    public async Task IssuedImmediately_ThePeerUsesItAtOnce()
    {
        await using ConnectionPair pair = await ConnectWithIdsAsync(DtlsProtocols.Dtls13);
        byte[] first = pair.Client.RemoteConnectionId.ToArray();

        await pair.Server.IssueConnectionIdsAsync(2, useImmediately: true, Token);
        await CarriesAsync(pair.Server, pair.Client);

        Assert.AreNotSequenceEqual(first, pair.Client.RemoteConnectionId.ToArray());
        Assert.AreEqual(1, pair.Client.SpareConnectionIds);
        AssertSame(pair.Client.RemoteConnectionId, (await LastToServerAsync(pair)).AsMemory(1, 8));
    }

    [TestMethod]
    public async Task RequestedConnectionIds_ArriveAsSpares()
    {
        await using ConnectionPair pair = await ConnectWithIdsAsync(DtlsProtocols.Dtls13);

        Assert.AreEqual(4, await pair.Client.RequestConnectionIdsAsync(4, Token));

        Assert.AreEqual(4, pair.Client.SpareConnectionIds);
    }

    [TestMethod]
    public async Task RequestedConnectionIds_WhenTheConnectionCloses_EndsTheWait()
    {
        await using ConnectionPair pair = await ConnectAsync(
            new DatagramPair(toServer: (_, _) => !_silent),
            DtlsProtocols.Dtls13,
            AskForIds
        );
        await TalkAsync(pair);
        _silent = true;
        Task<int> request = pair.Client.RequestConnectionIdsAsync(1, Token).AsTask();

        await pair.Client.CloseAsync(Token);

        _ = await Assert.ThrowsExactlyAsync<DtlsException>(() => request);
    }

    // A KeyUpdate that comes up while a NewConnectionId is unacknowledged follows it; both complete.
    [TestMethod]
    public async Task KeyUpdateDuringNewConnectionId_BothComplete()
    {
        await using ConnectionPair pair = await ConnectWithIdsAsync(DtlsProtocols.Dtls13);

        await pair.Server.IssueConnectionIdsAsync(2, cancellationToken: Token);
        await pair.Server.UpdateKeysAsync(Token);
        for (int i = 0; i < 4; i++)
        {
            await TalkAsync(pair);
        }

        Assert.AreEqual(2, pair.Client.SpareConnectionIds);
    }

    // RFC 9147 section 9: the messages need DTLS 1.3 with CIDs agreed, and a non-empty CID on the side
    // that gives them or the side that asks.
    [TestMethod]
    public async Task ConnectionIdManagement_WithoutTheRightCid_IsRefused()
    {
        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls13,
            client: static c => c.ConnectionIdLength = 0,
            server: static s => s.ConnectionIdLength = 8
        );

        _ = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            pair.Client.IssueConnectionIdsAsync(1, cancellationToken: Token).AsTask()
        );
        _ = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            pair.Server.RequestConnectionIdsAsync(1, Token).AsTask()
        );
    }

    [TestMethod]
    public async Task ConnectionIdManagement_InDtls12_IsRefused()
    {
        await using ConnectionPair pair = await ConnectWithIdsAsync(DtlsProtocols.Dtls12);

        _ = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            pair.Server.IssueConnectionIdsAsync(1, cancellationToken: Token).AsTask()
        );
    }

    private static void AskForIds(DtlsConnectionOptions options) => options.ConnectionIdLength = 8;

    private static void AssertSame(ReadOnlyMemory<byte> expected, ReadOnlyMemory<byte> actual) =>
        Assert.AreSequenceEqual(expected.ToArray(), actual.ToArray());

    private DatagramPair Recording() =>
        new(
            toServer: (_, datagram) =>
            {
                _toServer.Enqueue(datagram);
                return true;
            }
        );

    private Task<ConnectionPair> ConnectWithIdsAsync(DtlsProtocols version) =>
        ConnectAsync(Recording(), version, AskForIds);

    // The datagram that carried a message to the server.
    private async Task<byte[]> LastToServerAsync(ConnectionPair pair)
    {
        _toServer.Clear();
        await CarriesAsync(pair.Client, pair.Server);
        return _toServer.Last();
    }
}
