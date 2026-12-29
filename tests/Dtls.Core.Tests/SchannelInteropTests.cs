using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Crypto;

namespace Dtls.Core.Tests;

// Handshakes with Windows' Schannel in both directions: the handshake completes, both sides agree on
// the SRTP profile and the keying material, each has the other's certificate, and data crosses.
[TestClass]
[OSCondition(OperatingSystems.Windows)]
[SupportedOSPlatform("windows")]
[TestCategory("Interop")]
public sealed class SchannelInteropTests(TestContext testContext) : InteropTest(testContext)
{
    [TestMethod]
    [DataRow(DtlsKeyType.EcdsaP256, true)]
    [DataRow(DtlsKeyType.EcdsaP384, false)]
    [DataRow(DtlsKeyType.Rsa2048, true)]
    public async Task Connect_ToSchannelServer_AgreesOnKeys(
        DtlsKeyType keyType,
        bool smallDatagrams
    )
    {
        using CertificatePair certificates = new(keyType);
        using X509Certificate2 persisted = Persist(certificates.Server);
        DatagramPair path = new();
        DtlsClientConnectionOptions options = certificates.ClientOptions();
        options.MaximumDatagramSize = smallDatagrams ? 300 : 1200;

        Task<DtlsConnection> connecting = ConnectAsync(path.Client, options);
        using SchannelPeer schannel = await SchannelPeer.HandshakeAsync(
            path.Server,
            persisted,
            server: true,
            Log,
            Token
        );
        await using DtlsConnection connection = await connecting;

        await AssertAgreesAsync(connection, schannel, certificates.Client);
    }

    [TestMethod]
    [DataRow(DtlsKeyType.EcdsaP256, true)]
    [DataRow(DtlsKeyType.EcdsaP256, false)]
    [DataRow(DtlsKeyType.Rsa2048, true)]
    public async Task Accept_FromSchannelClient_AgreesOnKeys(
        DtlsKeyType keyType,
        bool cookieExchange
    )
    {
        using CertificatePair certificates = new(keyType);
        using X509Certificate2 persisted = Persist(certificates.Client);
        DatagramPair path = new();
        DtlsServerConnectionOptions options = certificates.ServerOptions();
        options.CookieExchange = cookieExchange;
        options.LoggerFactory = Log;

        Task<DtlsConnection> accepting = DtlsConnection
            .AcceptAsync(path.Server, options, Token)
            .AsTask();
        using SchannelPeer schannel = await SchannelPeer.HandshakeAsync(
            path.Client,
            persisted,
            server: false,
            Log,
            Token
        );
        await using DtlsConnection connection = await accepting;

        // This side chooses among the groups Schannel offers, X25519 first where it is one of them (RFC
        // 9325 section 4.2.1); whether Schannel's DTLS client offers it depends on the Windows build, so
        // the preference itself is checked where both sides are Dtls.Core.
        Assert.IsTrue(KeyShare.IsSupported(connection.NegotiatedGroup));
        await AssertAgreesAsync(connection, schannel, certificates.Server);
    }

    // Schannel signs in LSA, which cannot use an ephemeral key: the certificate is re-imported with a
    // key container that lives until the certificate is disposed.
    private static X509Certificate2 Persist(X509Certificate2 certificate) =>
        X509CertificateLoader.LoadPkcs12(
            certificate.Export(X509ContentType.Pkcs12),
            password: null
        );

    private async Task AssertAgreesAsync(
        DtlsConnection connection,
        SchannelPeer schannel,
        X509Certificate2 own
    )
    {
        Assert.AreEqual((int)connection.NegotiatedCipherSuite, schannel.CipherSuite);
        Assert.IsNotNull(connection.SrtpKeyingMaterial);
        Assert.AreEqual(schannel.SrtpProfile, connection.SrtpKeyingMaterial.Profile);
        Assert.AreSequenceEqual(
            Export(connection, SchannelPeer.KeyingMaterialLength),
            schannel.KeyingMaterial
        );
        Assert.AreSequenceEqual(own.RawData, schannel.RemoteCertificate);

        byte[] toSchannel = [.. "to-schannel"u8];
        await connection.SendAsync(toSchannel, Token);
        Assert.AreSequenceEqual(toSchannel, await schannel.ReceiveAsync(Token));

        await schannel.SendAsync([.. "from-schannel"u8], Token);
        Assert.AreEqual("from-schannel", await ReceiveTextAsync(connection));
    }
}
