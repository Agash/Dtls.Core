using Dtls.Core.Crypto;

namespace Dtls.Core.Tests;

// RFC 10024 section 4: the sizes, the order of the parts and the checks of X25519MLKEM768.
[TestClass]
public sealed class KeyExchange13Tests
{
    private const int EncapsulationKeySize = 1184;

    [TestInitialize]
    public void RequireMLKem()
    {
        if (!KeyExchange13.IsSupported(DtlsNamedGroup.X25519MLKem768))
        {
            Assert.Inconclusive("This platform has no ML-KEM.");
        }
    }

    [TestMethod]
    public void Hybrid_ClientAndServer_AgreeOnTheSecret()
    {
        using KeyExchange13 client = KeyExchange13.Offer(DtlsNamedGroup.X25519MLKem768);
        (byte[] serverShare, byte[] secret) = KeyExchange13.Answer(
            DtlsNamedGroup.X25519MLKem768,
            client.ClientShare
        );

        Assert.HasCount(1216, client.ClientShare);
        Assert.HasCount(1120, serverShare);
        Assert.HasCount(64, secret);
        CollectionAssert.AreEqual(secret, client.Complete(serverShare));
    }

    // FIPS 203 section 7.2: every coefficient is below the modulus, which all-ones bytes are not.
    [TestMethod]
    public void Hybrid_EncapsulationKeyOutOfRange_IsRefused()
    {
        using KeyExchange13 client = KeyExchange13.Offer(DtlsNamedGroup.X25519MLKem768);
        byte[] share = client.ClientShare;
        share.AsSpan(0, EncapsulationKeySize - 32).Fill(0xFF);

        AssertRefused(() => KeyExchange13.Answer(DtlsNamedGroup.X25519MLKem768, share));
    }

    [TestMethod]
    public void Hybrid_LowOrderX25519Share_IsRefusedOnBothSides()
    {
        using KeyExchange13 client = KeyExchange13.Offer(DtlsNamedGroup.X25519MLKem768);
        (byte[] serverShare, _) = KeyExchange13.Answer(
            DtlsNamedGroup.X25519MLKem768,
            client.ClientShare
        );
        byte[] clientShare = [.. client.ClientShare];
        clientShare.AsSpan(EncapsulationKeySize).Clear();
        serverShare.AsSpan(serverShare.Length - 32).Clear();

        AssertRefused(() => KeyExchange13.Answer(DtlsNamedGroup.X25519MLKem768, clientShare));
        AssertRefused(() => client.Complete(serverShare));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(32)]
    [DataRow(1119)]
    [DataRow(1121)]
    public void Hybrid_ShareOfAnotherLength_IsRefused(int length)
    {
        using KeyExchange13 client = KeyExchange13.Offer(DtlsNamedGroup.X25519MLKem768);

        AssertRefused(() => client.Complete(new byte[length]));
        AssertRefused(() => KeyExchange13.Answer(DtlsNamedGroup.X25519MLKem768, new byte[length]));
    }

    private static void AssertRefused(Action action) =>
        Assert.AreEqual(
            DtlsAlert.IllegalParameter,
            Assert.ThrowsExactly<DtlsException>(action).Alert
        );
}
