using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Threading.Channels;

namespace Dtls.Core.Tests;

[TestClass]
public sealed class DiagnosticsTests(TestContext testContext) : ConnectionTest(testContext)
{
    [TestMethod]
    public async Task Statistics_AfterAnExchange_CountWhatHappened()
    {
        await using ConnectionPair pair = await ConnectAsync(DtlsProtocols.Dtls13);

        await CarriesAsync(pair.Client, pair.Server);

        DtlsConnectionStatistics sent = pair.Client.Statistics;
        DtlsConnectionStatistics received = pair.Server.Statistics;
        Assert.IsNotNull(sent.HandshakeDuration);
        Assert.IsGreaterThan(0, sent.DatagramsSent);
        Assert.AreEqual(1, sent.ApplicationRecordsSent);
        Assert.AreEqual(1, received.ApplicationRecordsReceived);
        Assert.AreEqual(0, received.AuthenticationFailures);
    }

    [TestMethod]
    public async Task Metrics_Handshake_RecordsItsDurationAndOutcome()
    {
        ConcurrentQueue<string?> outcomes = new();
        using MeterListener listener = new();
        listener.InstrumentPublished = static (instrument, l) =>
        {
            if (instrument is { Meter.Name: "Dtls.Core", Name: "dtls.handshake.duration" })
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>(
            (_, _, tags, _) =>
            {
                foreach ((string name, object? value) in tags)
                {
                    if (name == "dtls.handshake.outcome")
                    {
                        outcomes.Enqueue(value as string);
                    }
                }
            }
        );
        listener.Start();

        await using ConnectionPair pair = await ConnectAsync(DtlsProtocols.Dtls13);

        Assert.IsGreaterThanOrEqualTo(2, outcomes.Count(static o => o == "connected"));
    }

    [TestMethod]
    public async Task ReceiveQueue_Full_DropsTheOldestAndCounts()
    {
        DatagramPair path = new();
        await using ConnectionPair pair = await ConnectAsync(
            path,
            DtlsProtocols.Dtls13,
            server: static s =>
            {
                s.ReceiveQueueCapacity = 2;
                s.ReceiveQueueFullMode = BoundedChannelFullMode.DropOldest;
            }
        );

        for (byte i = 0; i < 10; i++)
        {
            await pair.Client.SendAsync(new[] { i }, Token);
        }

        await path.Server.CaughtUpAsync(Token);

        Assert.AreEqual(10, pair.Server.Statistics.ApplicationRecordsReceived);
        Assert.AreEqual(8, pair.Server.Statistics.ApplicationRecordsDropped);
        Assert.AreSequenceEqual<byte>([8], await ReceiveAsync(pair.Server));
        Assert.AreSequenceEqual<byte>([9], await ReceiveAsync(pair.Server));
    }

    [TestMethod]
    public async Task ReceiveQueueFullMode_Wait_IsRefused() =>
        _ = await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(async () =>
            await DtlsConnection.ConnectAsync(
                new DatagramPair().Client,
                new DtlsClientConnectionOptions
                {
                    ReceiveQueueFullMode = BoundedChannelFullMode.Wait,
                },
                Token
            )
        );

    [TestMethod]
    public async Task MaximumDatagramSize_Lowered_ShrinksWhatOneSendCarries()
    {
        await using ConnectionPair pair = await ConnectAsync(DtlsProtocols.Dtls13);
        int before = pair.Client.MaximumApplicationDataSize;

        pair.Client.MaximumDatagramSize = 400;

        Assert.AreEqual(before - 800, pair.Client.MaximumApplicationDataSize);
        _ = await Assert.ThrowsExactlyAsync<ArgumentException>(() =>
            pair.Client.SendAsync(new byte[before], Token).AsTask()
        );
        await CarriesAsync(pair.Client, pair.Server);
    }
}
