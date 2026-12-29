using System.Globalization;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Dtls.Core.Tests;

// Handshakes with OpenSSL's s_server and s_client, each side checking the other: the handshake
// completes, the DTLS-SRTP keys both export are the same, and application data arrives.
[TestClass]
[TestCategory("Interop")]
public sealed partial class OpenSslInteropTests(TestContext testContext) : InteropTest(testContext)
{
    private const int KeyingMaterialLength = 56;
    private const string PskIdentity = "sensor-7";
    private const string PskHex = "000102030405060708090A0B0C0D0E0F1011121314151617";

    private static readonly DtlsPreSharedKey _preSharedKey = new(
        PskIdentity,
        Convert.FromHexString(PskHex)
    );

    // DTLS_OPENSSL when set, Homebrew's on macOS (whose /usr/bin/openssl is LibreSSL), and the PATH's otherwise.
    private static readonly string _openSsl = Environment.GetEnvironmentVariable("DTLS_OPENSSL")
        ?? Homebrew()
        ?? "openssl";

    [GeneratedRegex(@"Keying material: (?<value>[0-9A-F]+)", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex KeyingMaterial { get; }

    // The Windows builds of s_server wait on stdin when it is a pipe and never read the DTLS socket;
    // s_client works, so our server is checked there, and our client on Linux and macOS.
    [TestMethod]
    [OSCondition(OperatingSystems.Linux | OperatingSystems.OSX)]
    [DataRow(DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES128-GCM-SHA256", true)]
    [DataRow(DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES256-GCM-SHA384", false)]
    [DataRow(DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-CHACHA20-POLY1305", false)]
    [DataRow(DtlsKeyType.Rsa2048, "ECDHE-RSA-AES128-GCM-SHA256", false)]
    [DataRow(DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES128-CCM", false)]
    [DataRow(DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES256-CCM", true)]
    // OpenSSL rates an 8-byte tag at 64 bits of security, which only security level 0 admits.
    [DataRow(DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES128-CCM8:@SECLEVEL=0", false)]
    [DataRow(DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES256-CCM8:@SECLEVEL=0", false)]
    public async Task Connect_ToOpenSslServer_AgreesOnKeys(
        DtlsKeyType keyType,
        string cipher,
        bool smallDatagrams
    )
    {
        if (cipher.Contains("CCM", StringComparison.Ordinal) && !AesCcm.IsSupported)
        {
            Assert.Inconclusive("AES-CCM is not supported on this platform.");
        }

        using CertificatePair certificates = new(keyType);
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Server, Token);
        int port = Loopback.FreePort();
        using var server = PeerProcess.Start(
            Log,
            _openSsl,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_server -dtls1_2 -accept 127.0.0.1:{port} -cert {pem.Certificate} -key {pem.Key} -cipher {cipher} "
                    + $"-use_srtp SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80 -keymatexport {ExporterLabel} -keymatexportlen {KeyingMaterialLength} "
                    + $"-Verify 1 -mtu {(smallDatagrams ? 300 : 1400)}"
            )
        );
        await server.WaitForAsync("ACCEPT", Token);

        using var transport = UdpDatagramTransport.Connect(Loopback.At(port));
        DtlsClientConnectionOptions options = certificates.ClientOptions();
        options.MaximumDatagramSize = smallDatagrams ? 300 : 1200;

        // The 8-byte-tag CCM suites are offered only when asked for; offer every suite here so the
        // server's one cipher decides.
        options.CipherSuites =
        [
            .. Enum.GetValues<TlsCipherSuite>()
                .Where(static s => s.ToString().StartsWith("TLS_ECDHE_", StringComparison.Ordinal)),
        ];
        await using DtlsConnection connection = await ConnectAsync(transport, options);

        await AssertAgreesAsync(connection, server, SrtpProtectionProfile.AeadAes128Gcm);
        await SendTextAsync(connection, "from-dtls\n");
        await server.WaitForAsync("from-dtls", Token);
    }

    [TestMethod]
    [DataRow(DtlsKeyType.EcdsaP256, true)]
    [DataRow(DtlsKeyType.EcdsaP384, false)]
    [DataRow(DtlsKeyType.Rsa2048, true)]
    public async Task Accept_FromOpenSslClient_AgreesOnKeys(
        DtlsKeyType keyType,
        bool cookieExchange
    )
    {
        using CertificatePair certificates = new(keyType);
        DtlsServerConnectionOptions options = certificates.ServerOptions();
        options.CookieExchange = cookieExchange;

        await AcceptAsync(_openSsl, certificates, options);
    }

    // OpenSSL's server sends an identity hint only when told to.
    [TestMethod]
    [OSCondition(OperatingSystems.Linux | OperatingSystems.OSX)]
    [DataRow("ECDHE-PSK-CHACHA20-POLY1305", false)]
    [DataRow("ECDHE-PSK-CHACHA20-POLY1305", true)]
    [DataRow("PSK-AES128-GCM-SHA256", false)]
    [DataRow("PSK-AES256-GCM-SHA384", true)]
    public async Task Connect_ToOpenSslServerWithPreSharedKey_AgreesOnKeys(string cipher, bool hint)
    {
        int port = Loopback.FreePort();
        using var server = PeerProcess.Start(
            Log,
            _openSsl,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_server -dtls1_2 -accept 127.0.0.1:{port} -nocert -psk {PskHex} -psk_identity {PskIdentity} "
                    + $"-cipher {cipher} {(hint ? "-psk_hint anyone" : "")} "
                    + $"-keymatexport {ExporterLabel} -keymatexportlen {KeyingMaterialLength}"
            )
        );
        await server.WaitForAsync("ACCEPT", Token);

        using var transport = UdpDatagramTransport.Connect(Loopback.At(port));
        await using DtlsConnection connection = await ConnectAsync(
            transport,
            new DtlsClientConnectionOptions
            {
                PreSharedKeys = [_preSharedKey],
                CipherSuites = PskSuites(),
            }
        );

        await AssertSameKeysAsync(connection, server);
        Assert.AreEqual(
            cipher.StartsWith("PSK", StringComparison.Ordinal),
            connection.NegotiatedGroup == default
        );
        await SendTextAsync(connection, "from-dtls\n");
        await server.WaitForAsync("from-dtls", Token);
    }

    [TestMethod]
    [DataRow("ECDHE-PSK-CHACHA20-POLY1305")]
    [DataRow("PSK-AES128-GCM-SHA256")]
    [DataRow("PSK-CHACHA20-POLY1305")]
    public async Task Accept_FromOpenSslClientWithPreSharedKey_AgreesOnKeys(string cipher)
    {
        using ListeningTransport transport = new();
        using var client = PeerProcess.Start(
            Log,
            _openSsl,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_client -dtls1_2 -connect 127.0.0.1:{transport.Port} -psk {PskHex} -psk_identity {PskIdentity} "
                    + $"-cipher {cipher} -keymatexport {ExporterLabel} -keymatexportlen {KeyingMaterialLength}"
            )
        );
        await using DtlsConnection connection = await AcceptAsync(
            transport,
            new DtlsServerConnectionOptions
            {
                PreSharedKeySelector = static identity =>
                    identity.Span.SequenceEqual(_preSharedKey.Identity.Span) ? _preSharedKey : null,
                CipherSuites = PskSuites(),
            }
        );

        await AssertSameKeysAsync(connection, client);
        await SendTextAsync(connection, "to-openssl\n");
        await client.WaitForAsync("to-openssl", Token);
    }

    // The second connection resumes the session of the first (RFC 5077).
    [TestMethod]
    [OSCondition(OperatingSystems.Linux | OperatingSystems.OSX)]
    public async Task Connect_ToOpenSslServerAgain_ResumesTheSession()
    {
        using CertificatePair certificates = new();
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Server, Token);
        int port = Loopback.FreePort();
        using var server = PeerProcess.Start(
            Log,
            _openSsl,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_server -dtls1_2 -accept 127.0.0.1:{port} -cert {pem.Certificate} -key {pem.Key}"
            )
        );
        await server.WaitForAsync("ACCEPT", Token);
        DtlsSessionCache cache = new();
        for (int i = 0; i < 3; i++)
        {
            using var transport = UdpDatagramTransport.Connect(Loopback.At(port));
            DtlsClientConnectionOptions options = certificates.ClientOptions();
            options.SrtpProtectionProfiles = [];
            options.SessionCache = cache;
            await using DtlsConnection connection = await ConnectAsync(transport, options);

            Assert.AreEqual(i > 0, connection.IsResumed);
            string text = string.Create(CultureInfo.InvariantCulture, $"from-dtls-{i}");
            await SendTextAsync(connection, text + "\n");
            await server.WaitForAsync(text, Token);
        }
    }

    [TestMethod]
    public async Task Accept_FromOpenSslClientAgain_ResumesTheSession()
    {
        using CertificatePair certificates = new();
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Client, Token);
        using DtlsSessionTickets tickets = new();
        string session = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            await AcceptAsync(certificates, tickets, pem, $"-sess_out {session}", resumed: false);
            await AcceptAsync(certificates, tickets, pem, $"-sess_in {session}", resumed: true);
        }
        finally
        {
            File.Delete(session);
        }
    }

    // macOS ships LibreSSL as /usr/bin/openssl. It has no extended master secret, which Dtls.Core requires
    // by default: the default refuses it, and a server that allows the older derivation interoperates.
    [TestMethod]
    [OSCondition(OperatingSystems.OSX)]
    public async Task Accept_FromLibreSslClient_NeedsTheOlderMasterSecretAllowed()
    {
        const string LibreSsl = "/usr/bin/openssl";
        if (!File.Exists(LibreSsl))
        {
            Assert.Inconclusive("This macOS has no system openssl.");
        }

        using CertificatePair certificates = new();
        DtlsServerConnectionOptions options = certificates.ServerOptions();

        AuthenticationException error = await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () =>
                AcceptAsync(LibreSsl, certificates, options)
        );
        Assert.AreEqual(
            DtlsAlert.HandshakeFailure,
            Assert.IsInstanceOfType<DtlsException>(error.InnerException).Alert
        );

        options.RequireExtendedMasterSecret = false;
        await AcceptAsync(LibreSsl, certificates, options);
    }

    private static TlsCipherSuite[] PskSuites() =>
        [
            .. Enum.GetValues<TlsCipherSuite>()
                .Where(static s => s.ToString().Contains("PSK_", StringComparison.Ordinal)),
        ];

    private static string? Homebrew() =>
        OperatingSystem.IsMacOS()
            ? new[]
            {
                "/opt/homebrew/opt/openssl@3/bin/openssl",
                "/usr/local/opt/openssl@3/bin/openssl",
            }.FirstOrDefault(File.Exists)
            : null;

    private async Task AcceptAsync(
        string program,
        CertificatePair certificates,
        DtlsServerConnectionOptions options
    )
    {
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Client, Token);
        using ListeningTransport transport = new();
        using var client = PeerProcess.Start(
            Log,
            program,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_client -dtls1_2 -connect 127.0.0.1:{transport.Port} -cert {pem.Certificate} -key {pem.Key} "
                    + $"-use_srtp SRTP_AES128_CM_SHA1_80 -keymatexport {ExporterLabel} -keymatexportlen {KeyingMaterialLength}"
            )
        );
        await using DtlsConnection connection = await AcceptAsync(transport, options);

        await AssertAgreesAsync(connection, client, SrtpProtectionProfile.Aes128CmHmacSha180);
        await SendTextAsync(connection, "to-openssl\n");
        await client.WaitForAsync("to-openssl", Token);
        await client.WriteLineAsync("to-dtls", Token);
        Assert.StartsWith("to-dtls", await ReceiveTextAsync(connection));
    }

    private async Task AssertAgreesAsync(
        DtlsConnection connection,
        PeerProcess peer,
        SrtpProtectionProfile profile
    )
    {
        Assert.IsNotNull(connection.SrtpKeyingMaterial);
        Assert.AreEqual(profile, connection.SrtpKeyingMaterial.Profile);

        // RFC 9325 section 4.2.1: both sides prefer X25519.
        Assert.AreEqual(DtlsNamedGroup.X25519, connection.NegotiatedGroup);
        await AssertSameKeysAsync(connection, peer);
    }

    private async Task AcceptAsync(
        CertificatePair certificates,
        DtlsSessionTickets tickets,
        PemFiles pem,
        string session,
        bool resumed
    )
    {
        using ListeningTransport transport = new();
        using var client = PeerProcess.Start(
            Log,
            _openSsl,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_client -dtls1_2 -connect 127.0.0.1:{transport.Port} -cert {pem.Certificate} -key {pem.Key} {session}"
            )
        );
        DtlsServerConnectionOptions options = certificates.ServerOptions();
        options.SrtpProtectionProfiles = [];
        options.SessionTickets = tickets;
        await using DtlsConnection connection = await AcceptAsync(transport, options);

        Assert.AreEqual(resumed, connection.IsResumed);
        Assert.IsNotNull(connection.RemoteCertificate);
        Assert.AreEqual(certificates.Client.Thumbprint, connection.RemoteCertificate.Thumbprint);
        await SendTextAsync(connection, "to-openssl\n");
        await client.WaitForAsync("to-openssl", Token);
        await client.WaitForAsync(resumed ? "Reused, TLSv1.2" : "New, TLSv1.2", Token);
    }

    private async Task AssertSameKeysAsync(DtlsConnection connection, PeerProcess peer) =>
        Assert.AreEqual(
            await peer.WaitForAsync(KeyingMaterial, Token),
            Convert.ToHexString(Export(connection, KeyingMaterialLength))
        );
}
