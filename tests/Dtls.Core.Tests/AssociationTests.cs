using Dtls.Core.Handshake;
using Dtls.Core.Protocol;
using Dtls.Core.Records;

namespace Dtls.Core.Tests;

// The engine without its connection: key updates, key limits, alerts and what arrives where it does not belong.
[TestClass]
public sealed class AssociationTests
{
    private const long NoFailureLimit = 1L << 36;

    private static readonly TimeSpan _retransmission = TimeSpan.FromSeconds(1);

    // RFC 9846 section 4.3.1: a client that shares no version is told so, before any cookie, and the server stays ready
    // for the genuine client, whose address it may have been.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)]
    [DataRow(DtlsProtocols.Dtls13, DtlsProtocols.Dtls12)]
    public void Receive_HelloWithoutASharedVersion_IsRefusedAndForgotten(
        DtlsProtocols clientVersion,
        DtlsProtocols serverVersion
    )
    {
        using AssociationPair pair = new(clientVersion, server: server =>
            server.EnabledProtocols = serverVersion
        );

        pair.Client.Association.Start();
        pair.Server.Association.Start();
        pair.Pump();

        Assert.AreEqual(AssociationState.Failed, pair.Client.Association.State);
        Assert.AreEqual(
            DtlsAlert.ProtocolVersion,
            Assert.IsInstanceOfType<DtlsException>(pair.Client.Association.Error).Alert
        );
        Assert.AreEqual(AssociationState.Handshaking, pair.Server.Association.State);
        Assert.HasCount(1, pair.Server.Sent);
    }

    // RFC 9147 section 4.4: a path that loses every full datagram without a word is tried with smaller ones, and the
    // application's data keeps the size it was given. Each side finds out about its own flight.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void OnTimer_FullDatagramsVanish_SendsTheFlightInSmallerOnes(DtlsProtocols version)
    {
        using AssociationPair pair = new(version, keyType: DtlsKeyType.Rsa2048);
        pair.Client.Arrives = pair.Server.Arrives = static datagram => datagram.Length <= 600;
        pair.Client.Association.Start();
        pair.Server.Association.Start();
        pair.Pump();
        Assert.AreEqual(AssociationState.Handshaking, pair.Client.Association.State);

        for (int second = 0; second < 25; second++)
        {
            pair.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.AreEqual(
            AssociationState.Connected,
            pair.Client.Association.State,
            pair.Log.ToString()
        );
        Assert.AreEqual(
            AssociationState.Connected,
            pair.Server.Association.State,
            pair.Log.ToString()
        );
        Assert.AreEqual(1200, pair.Server.Association.MaximumDatagramSize);
    }

    // A cookie proves the client's address only once it is verified: a hello with a made-up one ends nothing.
    [TestMethod]
    public void Receive_UnacceptableHelloWithAMadeUpCookie_LeavesTheServerReady()
    {
        using AssociationPair pair = new(DtlsProtocols.Dtls13);
        pair.Client.Association.Start();
        pair.Server.Association.Start();
        pair.Client.Arrives = static _ => false;
        pair.Pump();

        pair.Server.Receive(
            HelloDatagram.Rewrite(pair.Client.Sent[^1], static hello =>
                hello with
                {
                    CipherSuites = [0x1399],
                    Extensions = hello.Extensions.Add(
                        ExtensionType.Cookie,
                        Messages13.Cookie([1, 2, 3])
                    ),
                }
            )
        );

        Assert.AreEqual(AssociationState.Handshaking, pair.Server.Association.State);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void UpdateKeys_EitherSide_MovesBothDirections(bool fromClient)
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls13);

        (fromClient ? pair.Client : pair.Server).Association.UpdateKeys();
        pair.Pump();

        // update_requested: the other side updates too, so every direction is on epoch 4.
        Assert.AreEqual((4, 4), pair.Client.Epochs);
        Assert.AreEqual((4, 4), pair.Server.Epochs);
        pair.Talk();
    }

    [TestMethod]
    public void UpdateKeys_Repeated_KeepsTheConnectionWorking()
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls13);

        for (int i = 1; i <= 9; i++)
        {
            (i % 2 == 0 ? pair.Client : pair.Server).Association.UpdateKeys();
            pair.Pump();
            Assert.AreEqual((3 + i, 3 + i), pair.Client.Epochs);
            Assert.AreEqual((3 + i, 3 + i), pair.Server.Epochs);
            pair.Talk();
        }
    }

    [TestMethod]
    public void UpdateKeys_Crossed_BothSidesSettle()
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls13);

        pair.Client.Association.UpdateKeys();
        pair.Server.Association.UpdateKeys();
        pair.Pump();
        pair.Talk();

        Assert.AreEqual(pair.Client.Epochs.Write, pair.Server.Epochs.Read);
        Assert.AreEqual(pair.Server.Epochs.Write, pair.Client.Epochs.Read);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void UpdateKeys_LostUpdateOrAck_IsRetransmittedUntilAcknowledged(bool loseUpdate)
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls13);
        AssociationPair.Peer loser = loseUpdate ? pair.Client : pair.Server;

        loser.Arrives = static _ => false;
        pair.Client.Association.UpdateKeys();
        pair.Pump();
        Assert.AreEqual(3, pair.Client.Epochs.Write);

        loser.Arrives = static _ => true;
        pair.Advance(_retransmission);

        Assert.AreEqual((4, 4), pair.Client.Epochs);
        Assert.AreEqual((4, 4), pair.Server.Epochs);
        pair.Talk();
    }

    [TestMethod]
    public void UpdateKeys_DataOfTheOldEpochAfterwards_IsStillRead()
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls13);
        pair.Client.Arrives = static _ => false;
        pair.Client.Association.Send("early"u8);
        pair.Pump();
        byte[] late = pair.Client.Sent[^1];

        pair.Client.Arrives = static _ => true;
        pair.Client.Association.UpdateKeys();
        pair.Pump();
        pair.Server.Receive(late);

        Assert.AreSequenceEqual("early"u8.ToArray(), pair.Server.Received[^1]);
    }

    [TestMethod]
    public void UpdateKeys_InDtls12_IsRefused()
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls12);

        _ = Assert.ThrowsExactly<InvalidOperationException>(pair.Client.Association.UpdateKeys);
    }

    // RFC 9846 section 6: in DTLS 1.3 every alert but close_notify and user_canceled is an error at any level; DTLS 1.2
    // keeps warnings as warnings (RFC 5246 section 7.2).
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls13, DtlsAlert.DecodeError, true)]
    [DataRow(DtlsProtocols.Dtls13, DtlsAlert.UserCanceled, false)]
    [DataRow(DtlsProtocols.Dtls12, DtlsAlert.DecodeError, false)]
    public void Receive_WarningAlert_IsAnErrorOnlyInDtls13(
        DtlsProtocols version,
        DtlsAlert alert,
        bool fails
    )
    {
        using AssociationPair pair = Connected(version);

        pair.Client.Context.SendAlert(alert, fatal: false);
        pair.Pump();

        Assert.AreEqual(
            fails ? AssociationState.Failed : AssociationState.Connected,
            pair.Server.Association.State
        );
    }

    [TestMethod]
    public void Receive_PostHandshakeMessageInTheHandshakeEpoch_IsIgnored()
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls13);

        Flight flight = new();
        flight.AddMessage(
            2,
            pair.Client.Context.Flights.Message(HandshakeType.KeyUpdate, static w =>
                w.WriteUInt8(1)
            )
        );
        pair.Client.Context.Flights.Send(flight, expectsAnswer: false);
        pair.Pump();

        Assert.AreEqual(3, pair.Server.Epochs.Read);
        Assert.AreEqual(AssociationState.Connected, pair.Server.Association.State);
        pair.Talk();
    }

    [TestMethod]
    public void Receive_ChangeCipherSpecInDtls13_IsIgnored()
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls13);

        pair.Server.Receive([20, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 1]);
        pair.Talk();

        Assert.AreEqual(3, pair.Server.Epochs.Read);
    }

    // RFC 9147 section 7: an ACK in the clear, which anyone can send, acknowledges nothing that was encrypted.
    [TestMethod]
    public void Receive_PlaintextAckOfEncryptedRecords_AcknowledgesNothing()
    {
        using AssociationPair pair = Connected(DtlsProtocols.Dtls13);
        pair.Client.Arrives = static _ => false;
        pair.Client.Association.UpdateKeys();
        pair.Pump();

        List<RecordNumber> everything =
        [
            .. Enumerable.Range(0, 30).Select(static i => new RecordNumber(3, (ulong)i)),
        ];
        using RecordWriter forger = new(1200);
        _ = forger.Write(ContentType.Ack, 0, AckMessage.Encode(everything));
        Assert.IsTrue(forger.Datagrams.TryDequeue(out OutgoingDatagram forged));
        pair.Client.Receive(forged.Memory.ToArray());
        forged.Return();

        Assert.AreEqual(3, pair.Client.Epochs.Write);
    }

    // RFC 9147 section 4.5.3: ahead of its AEAD's record limit a DTLS 1.3 side moves to new keys, and traffic carries on
    // across as many limits as it reaches.
    [TestMethod]
    public void Send_ReachingTheRecordLimitInDtls13_MovesToNewKeysAheadOfIt()
    {
        using AssociationPair pair = Connected(
            DtlsProtocols.Dtls13,
            clientLimits: new KeyUsageLimits(64, NoFailureLimit)
        );

        for (int i = 0; i < 200; i++)
        {
            pair.Client.Association.Send(new byte[200]);
            pair.Pump();
        }

        Assert.IsGreaterThanOrEqualTo(6, pair.Client.Epochs.Write);
        Assert.AreEqual(pair.Client.Epochs.Write, pair.Server.Epochs.Read);
        Assert.HasCount(200, pair.Server.Received);
        Assert.AreEqual(0, pair.Client.Association.Statistics.ApplicationRecordsHeldBack);
    }

    // Sections 4.5.3 and 8: at the limit, with the KeyUpdate not acknowledged, records are held back until the new keys
    // can go in; the connection stays up.
    [TestMethod]
    public void Send_AtTheRecordLimitWithTheUpdateUnacknowledged_HoldsRecordsBack()
    {
        using AssociationPair pair = Connected(
            DtlsProtocols.Dtls13,
            clientLimits: new KeyUsageLimits(16, NoFailureLimit)
        );
        pair.Server.Arrives = static _ => false;

        for (int i = 0; i < 30; i++)
        {
            pair.Client.Association.Send(new byte[16]);
        }

        Assert.AreEqual(AssociationState.Connected, pair.Client.Association.State);
        Assert.AreEqual(15, pair.Client.Association.Statistics.ApplicationRecordsHeldBack);

        // Once the peer's acknowledgement gets through, the new keys go in and records flow again.
        pair.Pump();
        pair.Server.Arrives = static _ => true;
        pair.Advance(_retransmission);
        pair.Talk();
    }

    // Section 8: a KeyUpdate waits while the client's last handshake flight is unacknowledged. Records reaching the limit
    // then are held back too, and one update waits, however many records reach it.
    [TestMethod]
    public void Send_AtTheRecordLimitWithTheHandshakeUnacknowledged_HoldsRecordsBack()
    {
        using AssociationPair pair = new(
            DtlsProtocols.Dtls13,
            clientLimits: new KeyUsageLimits(16, NoFailureLimit)
        );

        // The server's datagrams of epoch 3, its ACK of that flight (section 7.1), never arrive.
        pair.Server.Arrives = static d => (d[0] & 0xE3) != 0x23;
        pair.Connect();

        for (int i = 0; i < 30; i++)
        {
            pair.Client.Association.Send(new byte[16]);
        }

        Assert.AreEqual(AssociationState.Connected, pair.Client.Association.State);
        Assert.AreEqual(14, pair.Client.Association.Statistics.ApplicationRecordsHeldBack);
    }

    // DTLS 1.2 cannot change keys, so it ends the connection at the limit rather than exceed it.
    [TestMethod]
    public void Send_AtTheRecordLimitInDtls12_EndsTheConnection()
    {
        using AssociationPair pair = Connected(
            DtlsProtocols.Dtls12,
            clientLimits: new KeyUsageLimits(12, NoFailureLimit)
        );

        // The Finished was the first record under the keys.
        for (int i = 0; i < 11; i++)
        {
            pair.Client.Association.Send(new byte[16]);
        }

        _ = Assert.ThrowsExactly<InvalidOperationException>(() =>
            pair.Client.Association.Send(new byte[16])
        );
        Assert.AreEqual(AssociationState.Failed, pair.Client.Association.State);
    }

    // Section 4.5.3: before forgeries under the peer's keys reach the integrity limit, DTLS 1.3 asks the peer to update,
    // so the next forgeries count against fresh keys.
    [TestMethod]
    public void Receive_ForgeriesNearTheIntegrityLimitInDtls13_AsksThePeerForNewKeys()
    {
        using AssociationPair pair = Connected(
            DtlsProtocols.Dtls13,
            serverLimits: new KeyUsageLimits(ulong.MaxValue, 16)
        );

        for (int i = 0; i < 40; i++)
        {
            Forge(pair);
        }

        Assert.AreEqual(AssociationState.Connected, pair.Server.Association.State);
        Assert.IsGreaterThan(3, pair.Server.Epochs.Read);
        pair.Talk();
    }

    // DTLS 1.2 has no new keys to ask for: at the limit the connection ends, without an alert the forger would see.
    [TestMethod]
    public void Receive_ForgeriesAtTheIntegrityLimitInDtls12_EndsTheConnection()
    {
        using AssociationPair pair = Connected(
            DtlsProtocols.Dtls12,
            serverLimits: new KeyUsageLimits(ulong.MaxValue, 16)
        );

        for (int i = 0; i < 16; i++)
        {
            Assert.AreEqual(AssociationState.Connected, pair.Server.Association.State);
            Forge(pair);
        }

        Assert.AreEqual(AssociationState.Failed, pair.Server.Association.State);
    }

    // RFC 9147 section 9: a side has one RequestConnectionId open at a time; a lost one is sent again.
    [TestMethod]
    public void RequestConnectionIds_WhileOneIsUnanswered_IsRefusedUntilTheAnswer()
    {
        using AssociationPair pair = new(
            DtlsProtocols.Dtls13,
            static client => client.ConnectionIdLength = 8,
            static server => server.ConnectionIdLength = 8
        );
        pair.Connect();
        ConnectionIds ids = pair.Client.Association.ConnectionIds;
        pair.Client.Arrives = static _ => false;
        ids.Request(4);
        pair.Pump();

        _ = Assert.ThrowsExactly<InvalidOperationException>(() => ids.Request(1));

        pair.Client.Arrives = static _ => true;
        pair.Advance(_retransmission);
        Assert.AreEqual(4, ids.Spares);
        ids.Request(1);
        pair.Pump();
        Assert.AreEqual(5, ids.Spares);
    }

    // The return routability check needs connection IDs and both sides (draft-ietf-tls-dtls-rrc section 3).
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, 8, true, true, true)]
    [DataRow(DtlsProtocols.Dtls13, 8, true, true, true)]
    [DataRow(DtlsProtocols.Dtls13, 8, true, false, false)]
    [DataRow(DtlsProtocols.Dtls13, 8, false, true, false)]
    [DataRow(DtlsProtocols.Dtls12, null, true, true, false)]
    public void Connect_ReturnRoutabilityCheck_IsAgreedOnlyWhenBothSidesUseIt(
        DtlsProtocols version,
        int? connectionIdLength,
        bool clientChecks,
        bool serverChecks,
        bool agreed
    )
    {
        using AssociationPair pair = new(
            version,
            client => Configure(client, clientChecks),
            server => Configure(server, serverChecks)
        );
        pair.Connect();

        Assert.AreEqual(agreed, pair.Client.Association.ConnectionIds.ChecksReturnRoutability);
        Assert.AreEqual(agreed, pair.Server.Association.ConnectionIds.ChecksReturnRoutability);

        void Configure(DtlsConnectionOptions options, bool checks)
        {
            options.ConnectionIdLength = connectionIdLength;
            options.PeerAddressValidation = checks
                ? DtlsPeerAddressValidation.ReturnRoutabilityCheck
                : DtlsPeerAddressValidation.Application;
        }
    }

    // The server gets a record of the client's with its authentication tag damaged.
    private static void Forge(AssociationPair pair)
    {
        pair.Client.Arrives = static _ => false;
        pair.Client.Association.Send(new byte[16]);
        pair.Pump();
        pair.Client.Arrives = static _ => true;
        byte[] forged = [.. pair.Client.Sent[^1]];
        forged[^1] ^= 1;
        pair.Server.Receive(forged);
        pair.Pump();
    }

    private static AssociationPair Connected(
        DtlsProtocols version,
        KeyUsageLimits? clientLimits = null,
        KeyUsageLimits? serverLimits = null
    )
    {
        AssociationPair pair = new(version, clientLimits: clientLimits, serverLimits: serverLimits);
        pair.Connect();
        return pair;
    }
}
