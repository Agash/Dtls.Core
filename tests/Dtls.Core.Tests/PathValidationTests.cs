using System.Net;

namespace Dtls.Core.Tests;

// The return routability check (RFC 9853) step by step, on a clock of the test's own.
[TestClass]
public sealed class PathValidationTests
{
    // Longer than the check waits for one address, whatever the round trip.
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(6);

    // One of the three challenges of the shortest time the check waits.
    private static readonly TimeSpan _pace = TimeSpan.FromMilliseconds(70);

    public static IEnumerable<(
        DtlsProtocols Version,
        DtlsPeerAddressValidation Validation
    )> Checks =>
        [
            (DtlsProtocols.Dtls12, DtlsPeerAddressValidation.ReturnRoutabilityCheck),
            (DtlsProtocols.Dtls13, DtlsPeerAddressValidation.ReturnRoutabilityCheck),
            (DtlsProtocols.Dtls12, DtlsPeerAddressValidation.BasicReturnRoutabilityCheck),
            (DtlsProtocols.Dtls13, DtlsPeerAddressValidation.BasicReturnRoutabilityCheck),
        ];

    // Section 8.1.2.1, case 1: the old path is dead, as after a NAT rebinding.
    [TestMethod]
    [DynamicData(nameof(Checks))]
    public void Moved_IsFollowedOnceTheNewAddressAnswers(
        DtlsProtocols version,
        DtlsPeerAddressValidation validation
    )
    {
        using MovingClient pair = new(version, validation);
        pair.Address = MovingClient.Elsewhere;

        pair.ClientSends();
        bool asksOldAddress = validation == DtlsPeerAddressValidation.ReturnRoutabilityCheck;
        Assert.AreEqual(
            asksOldAddress ? MovingClient.Home : MovingClient.Elsewhere,
            pair.SentTo.First()
        );
        pair.Advance(_timeout);

        Assert.AreEqual(MovingClient.Elsewhere, pair.Followed, pair.Log.ToString());
    }

    // Case 2: the client answers at its old address, so its record was diverted. The attacker passes everything on.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void Diverted_WhileTheOldAddressAnswers_IsNotFollowed(DtlsProtocols version)
    {
        using MovingClient pair = new(version, DtlsPeerAddressValidation.ReturnRoutabilityCheck);

        pair.Arrive(pair.Divert(), MovingClient.Attacker);
        pair.Pump();
        pair.Advance(_timeout);

        Assert.AreEqual(MovingClient.Home, pair.Followed);
        Assert.DoesNotContain(MovingClient.Attacker, pair.SentTo);
    }

    // The old address's answer is copied and arrives first from the attacker's. It still says where the client is.
    [TestMethod]
    public void OldAddressAnswer_CopiedFromElsewhere_StillKeepsTheClient()
    {
        using MovingClient pair = new(
            DtlsProtocols.Dtls13,
            DtlsPeerAddressValidation.ReturnRoutabilityCheck
        );
        pair.Arrive(pair.Divert(), MovingClient.Attacker);
        _ = pair.PumpServer();

        pair.Arrive(pair.TakeAnswer(), MovingClient.Attacker);
        pair.Advance(_timeout);

        Assert.AreEqual(MovingClient.Home, pair.Followed);
        Assert.DoesNotContain(MovingClient.Attacker, pair.SentTo);
    }

    // The old address answers after the server has turned to the new one.
    [TestMethod]
    public void OldAddressAnswer_ComingLate_StillKeepsTheClient()
    {
        using MovingClient pair = new(
            DtlsProtocols.Dtls13,
            DtlsPeerAddressValidation.ReturnRoutabilityCheck
        );
        pair.Arrive(pair.Divert(), MovingClient.Attacker);
        _ = pair.PumpServer();
        byte[] late = pair.TakeAnswer();
        pair.Reaches = static _ => false;
        pair.Advance(_timeout);
        Assert.Contains(MovingClient.Attacker, pair.SentTo);

        pair.Arrive(late, MovingClient.Attacker);
        pair.ClientReceives(pair.Sent.Last(sent => sent.To.Equals(MovingClient.Attacker)).Datagram);
        pair.Arrive(pair.TakeAnswer(), MovingClient.Attacker);

        Assert.AreEqual(MovingClient.Home, pair.Followed);
    }

    // Section 5: an answer that comes from another address than the one asked shows nothing about either.
    [TestMethod]
    [DynamicData(nameof(Checks))]
    public void NewAddressAnswer_FromAThirdAddress_IsNotFollowed(
        DtlsProtocols version,
        DtlsPeerAddressValidation validation
    )
    {
        using MovingClient pair = new(version, validation);
        pair.Address = MovingClient.Elsewhere;
        pair.Arrive(pair.Divert(), MovingClient.Elsewhere);
        while (!pair.SentTo.Contains(MovingClient.Elsewhere))
        {
            pair.Reaches = static _ => false;
            pair.Advance(_pace);
        }

        pair.ClientReceives(
            pair.Sent.Last(sent => sent.To.Equals(MovingClient.Elsewhere)).Datagram
        );
        pair.Arrive(pair.TakeAnswer(), MovingClient.Attacker);

        Assert.AreEqual(MovingClient.Home, pair.Followed);
    }

    // Section 8.1.2: a newer record from the old address takes the connection back there.
    [TestMethod]
    [DynamicData(nameof(Checks))]
    public void NewerRecord_FromTheOldAddress_EndsTheCheck(
        DtlsProtocols version,
        DtlsPeerAddressValidation validation
    )
    {
        using MovingClient pair = new(version, validation);
        pair.Reaches = static _ => false;
        pair.Arrive(pair.Divert(), MovingClient.Attacker);
        pair.Pump();

        pair.ClientSends();
        int sent = pair.Sent.Count;
        pair.Advance(_timeout);

        Assert.HasCount(sent, pair.Sent);
        Assert.AreEqual(MovingClient.Home, pair.Followed);
    }

    // Section 5.2: a client that moved itself answers path_drop on the path it left, and is followed without waiting.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void FormerPath_IsAnsweredWithPathDrop(DtlsProtocols version)
    {
        using MovingClient pair = new(version, DtlsPeerAddressValidation.ReturnRoutabilityCheck);
        pair.Address = MovingClient.Elsewhere;
        pair.HearsHome = true;

        pair.ClientSends();

        Assert.AreEqual(MovingClient.Elsewhere, pair.Followed, pair.Log.ToString());
    }

    // Section 5.3: a challenge may be lost; each that follows has a cookie of its own.
    [TestMethod]
    public void LostChallenge_IsSentAgain()
    {
        using MovingClient pair = new(
            DtlsProtocols.Dtls13,
            DtlsPeerAddressValidation.BasicReturnRoutabilityCheck
        );
        pair.Address = MovingClient.Elsewhere;
        pair.Reaches = static _ => false;
        pair.ClientSends();
        Assert.HasCount(1, pair.Sent);

        pair.Reaches = static _ => true;
        pair.Advance(_pace);

        Assert.HasCount(2, pair.Sent);
        Assert.AreEqual(MovingClient.Elsewhere, pair.Followed, pair.Log.ToString());
    }

    // Section 5: an address that has not answered is sent at most three times what came from it, and gives up in the end.
    [TestMethod]
    [DynamicData(nameof(Checks))]
    public void SilentAddress_IsSentLittleAndNotFollowed(
        DtlsProtocols version,
        DtlsPeerAddressValidation validation
    )
    {
        using MovingClient pair = new(version, validation);
        pair.Reaches = static _ => false;

        // Three times this record is less than three challenges.
        byte[] record = pair.Divert(size: 1);
        pair.Arrive(record, MovingClient.Attacker);
        pair.Pump();
        for (int i = 0; i < 100; i++)
        {
            pair.Advance(_pace);
        }

        (EndPoint To, byte[] Datagram)[] sent =
        [
            .. pair.Sent.Where(sent => sent.To.Equals(MovingClient.Attacker)),
        ];
        Assert.IsNotEmpty(sent);
        Assert.IsLessThanOrEqualTo(3, sent.Length);
        Assert.IsLessThanOrEqualTo(3 * record.Length, sent.Sum(static s => s.Datagram.Length));
        Assert.AreEqual(MovingClient.Home, pair.Followed);
    }

    // Section 9: the new path gets an ID of its own when the peer gave a spare, so the paths cannot be linked.
    [TestMethod]
    public void NewAddress_GetsASpareConnectionId()
    {
        using MovingClient pair = new(
            DtlsProtocols.Dtls13,
            DtlsPeerAddressValidation.ReturnRoutabilityCheck
        );
        pair.Server.ConnectionIds.Request(1);
        pair.Pump();
        byte[] first = pair.Server.ConnectionIds.Remote.ToArray();
        pair.Sent.Clear();
        pair.Address = MovingClient.Elsewhere;

        pair.ClientSends();
        pair.Advance(_timeout);

        Assert.AreEqual(MovingClient.Elsewhere, pair.Followed);
        Assert.AreNotSequenceEqual(first, pair.Server.ConnectionIds.Remote.ToArray());
        Assert.IsTrue(
            pair.Sent.Where(static sent => sent.To.Equals(MovingClient.Elsewhere))
                .All(sent => sent.Datagram.AsSpan().IndexOf(first) < 0)
        );
        pair.ClientSends();
    }

    // Nothing follows close_notify (RFC 9846 section 6.1).
    [TestMethod]
    public void Shutdown_EndsTheCheck()
    {
        using MovingClient pair = new(
            DtlsProtocols.Dtls13,
            DtlsPeerAddressValidation.BasicReturnRoutabilityCheck
        );
        pair.Reaches = static _ => false;
        pair.Arrive(pair.Divert(), MovingClient.Attacker);
        pair.Server.Shutdown();
        pair.Pump();
        int sent = pair.Sent.Count;

        pair.Advance(_timeout);

        Assert.HasCount(sent, pair.Sent);
    }
}
