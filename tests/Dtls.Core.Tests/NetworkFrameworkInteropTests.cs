using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace Dtls.Core.Tests;

// Handshakes with Apple's Network.framework in both directions, through tests/NetworkFrameworkPeer:
// the handshake completes, both sides agree on the cipher suite and the exported keying material,
// each has the other's certificate, and data crosses. Network.framework has no DTLS-SRTP, so
// use_srtp is not offered here; the exporter it would feed is compared directly. The time limit covers the Swift
// compiler, which builds the peer on each start.
[TestClass]
[OSCondition(OperatingSystems.OSX)]
[TestCategory("Interop")]
public sealed partial class NetworkFrameworkInteropTests(TestContext testContext)
    : InteropTest(testContext)
{
    private const string Password = "dtls";
    private const int KeyingMaterialLength = 60;
    private const int TimeLimit = 180_000;

    [GeneratedRegex(@"READY (?<value>\d+)", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex Ready { get; }

    [GeneratedRegex(@"CIPHER (?<value>\d+)", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex Cipher { get; }

    [GeneratedRegex(@"KEY (?<value>[0-9A-F]+)", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex Key { get; }

    [GeneratedRegex(@"PEER (?<value>[0-9A-F]+)", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex Peer { get; }

    [TestMethod]
    [Timeout(TimeLimit, CooperativeCancellation = true)]
    [DataRow(DtlsKeyType.EcdsaP256)]
    [DataRow(DtlsKeyType.Rsa2048)]
    public async Task Connect_ToNetworkFrameworkServer_AgreesOnKeys(DtlsKeyType keyType)
    {
        using CertificatePair certificates = new(keyType);
        string identity = await WriteIdentityAsync(certificates.Server);
        try
        {
            using PeerProcess server = Start($"server {identity} {Password}");
            string port = await server.WaitForAsync(Ready, Token);
            using var transport = UdpDatagramTransport.Connect(
                Loopback.At(int.Parse(port, CultureInfo.InvariantCulture))
            );
            DtlsClientConnectionOptions options = certificates.ClientOptions();
            options.SrtpProtectionProfiles = [];

            await using DtlsConnection connection = await ConnectAsync(transport, options);

            await AssertAgreesAsync(connection, server, certificates.Client);
        }
        finally
        {
            File.Delete(identity);
        }
    }

    [TestMethod]
    [Timeout(TimeLimit, CooperativeCancellation = true)]
    [DataRow(DtlsKeyType.EcdsaP256, true)]
    [DataRow(DtlsKeyType.Rsa2048, false)]
    public async Task Accept_FromNetworkFrameworkClient_AgreesOnKeys(
        DtlsKeyType keyType,
        bool cookieExchange
    )
    {
        using CertificatePair certificates = new(keyType);
        string identity = await WriteIdentityAsync(certificates.Client);
        try
        {
            using ListeningTransport transport = new();
            using PeerProcess client = Start(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"client {transport.Port} {identity} {Password}"
                )
            );
            DtlsServerConnectionOptions options = certificates.ServerOptions();
            options.SrtpProtectionProfiles = [];
            options.CookieExchange = cookieExchange;

            // The clock starts when the client is compiled, long after this side is ready.
            options.HandshakeTimeout = TimeSpan.FromMilliseconds(TimeLimit);

            await using DtlsConnection connection = await AcceptAsync(transport, options);

            await AssertAgreesAsync(connection, client, certificates.Server);
        }
        finally
        {
            File.Delete(identity);
        }
    }

    // tests/NetworkFrameworkPeer/peer.swift, found from the test assembly's directory.
    private static string Script()
    {
        for (
            DirectoryInfo? directory = new(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            string candidate = Path.Combine(
                directory.FullName,
                "tests",
                "NetworkFrameworkPeer",
                "peer.swift"
            );
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException("tests/NetworkFrameworkPeer/peer.swift was not found.");
    }

    private PeerProcess Start(string arguments) =>
        PeerProcess.Start(Log, "swift", $"{Script()} {arguments}");

    // The certificate and its key as a PKCS #12 file, which Security.framework imports.
    private async Task<string> WriteIdentityAsync(X509Certificate2 certificate)
    {
        string path = Path.GetTempFileName();
        await File.WriteAllBytesAsync(
            path,
            certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pkcs12TripleDesSha1, Password),
            Token
        );
        return path;
    }

    private async Task AssertAgreesAsync(
        DtlsConnection connection,
        PeerProcess peer,
        X509Certificate2 own
    )
    {
        string cipher = await peer.WaitForAsync(Cipher, Token);
        Assert.AreEqual(
            DtlsNamedGroup.X25519,
            connection.NegotiatedGroup,
            "RFC 9325 section 4.2.1"
        );
        Assert.AreEqual(
            (int)connection.NegotiatedCipherSuite,
            int.Parse(cipher, CultureInfo.InvariantCulture)
        );

        // sec_protocol_metadata_create_secret exports with an empty context, not with none (RFC 5705 tells
        // them apart; OpenSSL and Schannel export without one and agree with Dtls.Core there).
        byte[] ours = new byte[KeyingMaterialLength];
        connection.ExportKeyingMaterial(ExporterLabel, [], ours);
        Assert.AreEqual(Convert.ToHexString(ours), await peer.WaitForAsync(Key, Token));
        Assert.AreEqual(Convert.ToHexString(own.RawData), await peer.WaitForAsync(Peer, Token));

        await SendTextAsync(connection, "to-network-framework");
        await peer.WaitForAsync("RECV to-network-framework", Token);
        Assert.AreEqual("from-network-framework", await ReceiveTextAsync(connection));
    }
}
