using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Protocol;

namespace Dtls.Core.Tests;

// Handshakes authenticated by public keys without certificates (RFC 7250).
[TestClass]
public sealed class RawPublicKeyTests(TestContext testContext) : ConnectionTest(testContext)
{
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP384)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.Rsa2048)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP256)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP384)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.Rsa2048)]
    public async Task Handshake_BothSidesWithAKey_NeedsNoCertificate(
        DtlsProtocols version,
        DtlsKeyType type
    )
    {
        using AsymmetricAlgorithm clientKey = Key(type);
        using AsymmetricAlgorithm serverKey = Key(type);
        await using ConnectionPair pair = await ConnectAsync(
            version,
            client: o =>
            {
                o.ClientAuthenticationOptions = new SslClientAuthenticationOptions();
                o.AuthenticationKey = clientKey;
                o.RemotePublicKeyValidationCallback = Only(serverKey);
            },
            server: o =>
            {
                o.ServerAuthenticationOptions = new SslServerAuthenticationOptions
                {
                    ClientCertificateRequired = true,
                };
                o.AuthenticationKey = serverKey;
                o.RemotePublicKeyValidationCallback = Only(clientKey);
            }
        );

        Assert.IsNull(pair.Client.RemoteCertificate);
        Assert.IsNull(pair.Server.RemoteCertificate);
        AssertKey(serverKey, pair.Client);
        AssertKey(clientKey, pair.Server);
        await TalkAsync(pair);
    }

    // Each side chooses for itself.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, true)]
    [DataRow(DtlsProtocols.Dtls12, false)]
    [DataRow(DtlsProtocols.Dtls13, true)]
    [DataRow(DtlsProtocols.Dtls13, false)]
    public async Task Handshake_OneSideWithAKey_TheOtherWithACertificate(
        DtlsProtocols version,
        bool clientHasKey
    )
    {
        using AsymmetricAlgorithm key = Key(DtlsKeyType.EcdsaP256);
        await using ConnectionPair pair = await ConnectAsync(
            version,
            client: o => Use(o, provides: clientHasKey),
            server: o => Use(o, provides: !clientHasKey)
        );

        DtlsConnection verifier = clientHasKey ? pair.Server : pair.Client;
        DtlsConnection owner = clientHasKey ? pair.Client : pair.Server;
        Assert.IsNull(verifier.RemoteCertificate);
        AssertKey(key, verifier);
        Assert.IsNotNull(owner.RemoteCertificate);
        await TalkAsync(pair);

        void Use(DtlsConnectionOptions options, bool provides)
        {
            if (provides)
            {
                options.AuthenticationKey = key;
            }
            else
            {
                options.RemotePublicKeyValidationCallback = Only(key);
            }
        }
    }

    // A peer that knows nothing of raw public keys gets the certificate, when there is one.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Handshake_PeerWithoutRawKeys_GetsTheCertificate(DtlsProtocols version)
    {
        using AsymmetricAlgorithm key = Key(DtlsKeyType.Rsa2048);
        await using ConnectionPair pair = await ConnectAsync(version, server: o =>
        {
            o.AuthenticationKey = key;
            o.RemotePublicKeyValidationCallback = static _ => false;
        });

        Assert.IsNotNull(pair.Client.RemoteCertificate);
        Assert.IsNotNull(pair.Server.RemoteCertificate);
        await TalkAsync(pair);
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, true)]
    [DataRow(DtlsProtocols.Dtls12, false)]
    [DataRow(DtlsProtocols.Dtls13, true)]
    [DataRow(DtlsProtocols.Dtls13, false)]
    public void Handshake_UnknownKey_IsRefused(DtlsProtocols version, bool byClient)
    {
        using AsymmetricAlgorithm key = Key(DtlsKeyType.EcdsaP256);
        using AssociationPair pair = new(
            version,
            o => Use(o, trusts: !byClient),
            o => Use(o, trusts: byClient)
        );
        pair.Client.Association.Start();
        pair.Server.Association.Start();
        pair.Pump();

        (AssociationPair.Peer refuses, AssociationPair.Peer refused) = byClient
            ? (pair.Client, pair.Server)
            : (pair.Server, pair.Client);
        DtlsException error = Assert.IsInstanceOfType<DtlsException>(refuses.Association.Error);
        Assert.AreEqual(DtlsAlert.BadCertificate, error.Alert);
        Assert.IsFalse(error.IsRemote);
        Assert.AreEqual(AssociationState.Failed, refused.Association.State);

        void Use(DtlsConnectionOptions options, bool trusts)
        {
            options.AuthenticationKey = key;
            options.RemotePublicKeyValidationCallback = _ => trusts;
        }
    }

    // Pinned keys are not a way in for whoever has a certificate from a public authority.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, true)]
    [DataRow(DtlsProtocols.Dtls12, false)]
    [DataRow(DtlsProtocols.Dtls13, true)]
    [DataRow(DtlsProtocols.Dtls13, false)]
    public async Task Handshake_CertificateWhereAKeyIsExpected_IsRefused(
        DtlsProtocols version,
        bool byClient
    )
    {
        (DtlsException client, DtlsException server) = await FailAsync(
            new DatagramPair(),
            o => o.EnabledProtocols = version,
            o =>
            {
                if (byClient)
                {
                    o.ClientAuthenticationOptions.RemoteCertificateValidationCallback = null;
                    o.RemotePublicKeyValidationCallback = static _ => true;
                }
            },
            o =>
            {
                if (!byClient)
                {
                    o.ServerAuthenticationOptions.RemoteCertificateValidationCallback = null;
                    o.RemotePublicKeyValidationCallback = static _ => true;
                }
            }
        );

        Assert.AreEqual(DtlsAlert.UnsupportedCertificate, client.Alert);
        Assert.AreEqual(DtlsAlert.UnsupportedCertificate, server.Alert);
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void Handshake_Resumed_ChecksTheKeyAgain(DtlsProtocols version)
    {
        using AsymmetricAlgorithm key = Key(DtlsKeyType.EcdsaP256);
        using DtlsSessionTickets tickets = new();
        DtlsSessionCache cache = new();
        for (int i = 0; i < 2; i++)
        {
            using AssociationPair pair = Pair(Only(key));
            pair.Connect();
            Assert.AreEqual(i > 0, pair.Server.Association.Negotiated.IsResumed);
            Assert.IsNotNull(pair.Server.Association.Negotiated.RemoteKey);
            Assert.IsNull(pair.Client.Association.Negotiated.RemoteCertificate);
            pair.Talk();
        }

        using AssociationPair refused = Pair(static _ => false);
        refused.Client.Association.Start();
        refused.Server.Association.Start();
        refused.Pump();
        Assert.AreEqual(AssociationState.Failed, refused.Client.Association.State);

        AssociationPair Pair(Func<PublicKey, bool> trusts) =>
            new(
                version,
                o =>
                {
                    o.AuthenticationKey = key;
                    o.RemotePublicKeyValidationCallback = trusts;
                    ((DtlsClientConnectionOptions)o).SessionCache = cache;
                },
                o =>
                {
                    o.AuthenticationKey = key;
                    o.RemotePublicKeyValidationCallback = trusts;
                    ((DtlsServerConnectionOptions)o).SessionTickets = tickets;
                }
            );
    }

    // RFC 9846 section 4.5.1.2: a certificate whose key usage leaves out signatures cannot sign a handshake.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Handshake_CertificateNotForSignatures_IsRefused(DtlsProtocols version)
    {
        using var key = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=encipherment-only",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, critical: true)
        );
        using X509Certificate2 certificate = request.CreateSelfSigned(
            TimeProvider.System.GetUtcNow().AddDays(-1),
            TimeProvider.System.GetUtcNow().AddDays(1)
        );
        using X509Certificate2 usable = X509CertificateLoader.LoadPkcs12(
            certificate.Export(X509ContentType.Pkcs12),
            password: null
        );
        (DtlsException client, _) = await FailAsync(
            new DatagramPair(),
            o => o.EnabledProtocols = version,
            o =>
                o.ClientAuthenticationOptions.RemoteCertificateValidationCallback = DtlsFingerprint
                    .Compute(usable)
                    .CreateValidationCallback(),
            o => o.ServerAuthenticationOptions.ServerCertificate = usable
        );

        Assert.AreEqual(DtlsAlert.BadCertificate, client.Alert);
        Assert.IsFalse(client.IsRemote);
    }

    [TestMethod]
    public async Task Accept_UnsupportedKey_IsRefused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        _ = await Assert.ThrowsExactlyAsync<ArgumentException>(() =>
            DtlsConnection
                .AcceptAsync(
                    new DatagramPair().Server,
                    new DtlsServerConnectionOptions { AuthenticationKey = key },
                    Token
                )
                .AsTask()
        );
    }

    private static AsymmetricAlgorithm Key(DtlsKeyType type) =>
        type switch
        {
            DtlsKeyType.EcdsaP256 => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            DtlsKeyType.EcdsaP384 => ECDsa.Create(ECCurve.NamedCurves.nistP384),
            _ => RSA.Create(2048),
        };

    private static Func<PublicKey, bool> Only(AsymmetricAlgorithm key) =>
        candidate =>
            candidate
                .ExportSubjectPublicKeyInfo()
                .AsSpan()
                .SequenceEqual(key.ExportSubjectPublicKeyInfo());

    private static void AssertKey(AsymmetricAlgorithm expected, DtlsConnection connection)
    {
        Assert.IsNotNull(connection.RemotePublicKey);
        Assert.AreSequenceEqual(
            expected.ExportSubjectPublicKeyInfo(),
            connection.RemotePublicKey.ExportSubjectPublicKeyInfo()
        );
    }
}
