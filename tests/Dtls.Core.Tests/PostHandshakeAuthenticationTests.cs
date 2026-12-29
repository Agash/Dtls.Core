using System.Security.Cryptography;
using Dtls.Core.Handshake;

namespace Dtls.Core.Tests;

// A DTLS 1.3 server that asks for the client's certificate during the connection (RFC 9846 section 4.7.2).
[TestClass]
public sealed class PostHandshakeAuthenticationTests(TestContext testContext)
    : ConnectionTest(testContext)
{
    [TestMethod]
    public async Task RequestClientCertificateAsync_ClientHasOne_Authenticates()
    {
        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls13,
            client: Allow,
            server: NotInTheHandshake
        );
        Assert.IsNull(pair.Server.RemoteCertificate);

        // Asked twice at once, the client answers once.
        ValueTask<bool> first = pair.Server.RequestClientCertificateAsync(Token);
        ValueTask<bool> second = pair.Server.RequestClientCertificateAsync(Token);
        Assert.IsTrue(await first);
        Assert.IsTrue(await second);
        Assert.IsNotNull(pair.Server.RemoteCertificate);
        await TalkAsync(pair);

        // And again under newer keys, which its Finished is made with.
        await pair.Client.UpdateKeysAsync(Token);
        Assert.IsTrue(await pair.Server.RequestClientCertificateAsync(Token));
        await TalkAsync(pair);
    }

    [TestMethod]
    public async Task RequestClientCertificateAsync_ClientHasNone_IsToldSo()
    {
        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls13,
            client: static o =>
            {
                Allow(o);
                o.ClientAuthenticationOptions.ClientCertificates = null;
            },
            server: NotInTheHandshake
        );

        Assert.IsFalse(await pair.Server.RequestClientCertificateAsync(Token));
        Assert.IsNull(pair.Server.RemoteCertificate);
        await TalkAsync(pair);
    }

    [TestMethod]
    public async Task RequestClientCertificateAsync_CertificateRefused_EndsTheConnection()
    {
        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls13,
            client: Allow,
            server: static o =>
            {
                NotInTheHandshake(o);
                o.ServerAuthenticationOptions.RemoteCertificateValidationCallback = static (
                    _,
                    _,
                    _,
                    _
                ) => false;
            }
        );

        DtlsException error = await Assert.ThrowsExactlyAsync<DtlsException>(() =>
            pair.Server.RequestClientCertificateAsync(Token).AsTask()
        );
        Assert.AreEqual(DtlsAlert.BadCertificate, error.Alert);
        Assert.IsNull(pair.Server.RemoteCertificate);
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls13, false, true)]
    [DataRow(DtlsProtocols.Dtls13, true, false)]
    [DataRow(DtlsProtocols.Dtls12, true, true)]
    public async Task RequestClientCertificateAsync_NotPossible_Throws(
        DtlsProtocols version,
        bool allowed,
        bool byServer
    )
    {
        await using ConnectionPair pair = await ConnectAsync(version, client: o =>
            o.AllowPostHandshakeAuthentication = allowed
        );

        _ = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            (byServer ? pair.Server : pair.Client).RequestClientCertificateAsync(Token).AsTask()
        );
        await TalkAsync(pair);
    }

    [TestMethod]
    public async Task RequestClientCertificateAsync_ClientCloses_Throws()
    {
        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls13,
            client: Allow,
            server: NotInTheHandshake
        );
        await pair.Client.CloseAsync(Token);
        Assert.AreEqual(0, await pair.Server.ReceiveAsync(new byte[16], Token));

        DtlsException error = await Assert.ThrowsExactlyAsync<DtlsException>(() =>
            pair.Server.RequestClientCertificateAsync(Token).AsTask()
        );
        Assert.AreEqual(DtlsAlert.CloseNotify, error.Alert);
    }

    // Whatever is lost, the request and the answer come again.
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void Request_DatagramsLost_IsAnsweredAfterRetransmission(bool fromClient)
    {
        using AssociationPair pair = Pair();
        pair.Connect();
        AssociationPair.Peer loses = fromClient ? pair.Client : pair.Server;
        int left = 3;
        loses.Arrives = _ => left-- <= 0;

        pair.Server.Association.RequestClientCertificate();
        pair.Pump();
        for (int i = 0; i < 4; i++)
        {
            pair.Advance(TimeSpan.FromSeconds(8));
        }

        Assert.IsTrue(pair.Server.Association.ClientAuthenticated, pair.Log.ToString());
        pair.Talk();
    }

    // RFC 9147 section 7.1: the answer acknowledges the request, and one ACK the answer.
    [TestMethod]
    public void Request_AnsweredAtOnce_TakesOneDatagramEachWay()
    {
        using AssociationPair pair = Pair();
        pair.Connect();
        int fromClient = pair.Client.Sent.Count;
        int fromServer = pair.Server.Sent.Count;

        pair.Server.Association.RequestClientCertificate();
        pair.Pump();

        Assert.IsTrue(pair.Server.Association.ClientAuthenticated, pair.Log.ToString());
        Assert.HasCount(fromClient + 1, pair.Client.Sent);
        Assert.HasCount(fromServer + 2, pair.Server.Sent);

        // The request counts as acknowledged, so the next message goes.
        ushort epoch = pair.Server.Epochs.Write;
        pair.Server.Association.UpdateKeys();
        pair.Pump();
        Assert.AreEqual(epoch + 1, pair.Server.Epochs.Write);
        pair.Talk();
    }

    // Naming a key is not enough: the client has to sign with it. Raw public keys work as in the handshake.
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void Request_RawPublicKey_HasToSign(bool holdsTheKey)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using SwitchedKey clientKey = new(key);
        using AssociationPair pair = new(
            DtlsProtocols.Dtls13,
            o =>
            {
                Allow((DtlsClientConnectionOptions)o);
                o.AuthenticationKey = clientKey;
            },
            static o => o.RemotePublicKeyValidationCallback = static _ => true
        );
        pair.Connect();
        clientKey.SignsWithAnother = !holdsTheKey;

        pair.Server.Association.RequestClientCertificate();
        pair.Pump();

        if (holdsTheKey)
        {
            Assert.IsTrue(pair.Server.Association.ClientAuthenticated, pair.Log.ToString());
            pair.Talk();
        }
        else
        {
            Assert.AreEqual(
                DtlsAlert.DecryptError,
                Assert.IsInstanceOfType<DtlsException>(pair.Server.Association.Error).Alert
            );
        }
    }

    [TestMethod]
    public void Receive_AnswerToAnotherRequest_EndsTheConnection()
    {
        using AssociationPair pair = Pair();
        pair.Connect();
        pair.Server.Arrives = static _ => false;
        pair.Server.Association.RequestClientCertificate();
        pair.Client.Context.Flights.Queue(
            HandshakeType.Certificate,
            new Certificate13([1], []).Encode
        );
        pair.Pump();

        Assert.AreEqual(
            DtlsAlert.IllegalParameter,
            Assert.IsInstanceOfType<DtlsException>(pair.Server.Association.Error).Alert
        );
    }

    [TestMethod]
    public void Receive_RequestNotAllowed_EndsTheConnection()
    {
        using AssociationPair pair = new(DtlsProtocols.Dtls13);
        pair.Connect();
        pair.Server.Context.Flights.Queue(
            HandshakeType.CertificateRequest,
            CertificateRequest13.Create([1]).Encode
        );
        pair.Pump();

        Assert.AreEqual(
            DtlsAlert.UnexpectedMessage,
            Assert.IsInstanceOfType<DtlsException>(pair.Client.Association.Error).Alert
        );
    }

    [TestMethod]
    public void Receive_AnswerWithoutRequest_EndsTheConnection()
    {
        using AssociationPair pair = Pair();
        pair.Connect();
        pair.Client.Context.Flights.Queue(
            HandshakeType.Certificate,
            new Certificate13([1], []).Encode
        );
        pair.Pump();

        Assert.AreEqual(
            DtlsAlert.UnexpectedMessage,
            Assert.IsInstanceOfType<DtlsException>(pair.Server.Association.Error).Alert
        );
    }

    private static void Allow(DtlsClientConnectionOptions options) =>
        options.AllowPostHandshakeAuthentication = true;

    private static void NotInTheHandshake(DtlsServerConnectionOptions options) =>
        options.ServerAuthenticationOptions.ClientCertificateRequired = false;

    private static AssociationPair Pair() =>
        new(
            DtlsProtocols.Dtls13,
            static o => Allow((DtlsClientConnectionOptions)o),
            static o => NotInTheHandshake((DtlsServerConnectionOptions)o)
        );

    // Shows one key, and signs with it until told to sign with another.
    private sealed class SwitchedKey(ECDsa key) : ECDsa
    {
        private readonly ECDsa _other = Create(ECCurve.NamedCurves.nistP256);

        public bool SignsWithAnother { get; set; }

        public override int KeySize => key.KeySize;

        public override byte[] ExportSubjectPublicKeyInfo() => key.ExportSubjectPublicKeyInfo();

        public override byte[] SignHash(byte[] hash) =>
            (SignsWithAnother ? _other : key).SignHash(hash);

        public override bool VerifyHash(byte[] hash, byte[] signature) =>
            key.VerifyHash(hash, signature);

        protected override void Dispose(bool disposing)
        {
            _other.Dispose();
            base.Dispose(disposing);
        }
    }
}
