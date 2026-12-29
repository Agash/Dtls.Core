using System.Globalization;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES128-GCM-SHA256", true)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES256-GCM-SHA384", false)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-CHACHA20-POLY1305", false)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.Rsa2048, "ECDHE-RSA-AES128-GCM-SHA256", false)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES128-CCM", false)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256, "ECDHE-ECDSA-AES256-CCM", true)]
    // OpenSSL rates an 8-byte tag at 64 bits of security, which only security level 0 admits.
    [DataRow(
        DtlsProtocols.Dtls12,
        DtlsKeyType.EcdsaP256,
        "ECDHE-ECDSA-AES128-CCM8:@SECLEVEL=0",
        false
    )]
    [DataRow(
        DtlsProtocols.Dtls12,
        DtlsKeyType.EcdsaP256,
        "ECDHE-ECDSA-AES256-CCM8:@SECLEVEL=0",
        false
    )]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP256, "TLS_AES_128_GCM_SHA256", true)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP384, "TLS_AES_256_GCM_SHA384", false)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.Rsa2048, "TLS_CHACHA20_POLY1305_SHA256", false)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP256, "TLS_AES_128_CCM_SHA256", true)]
    public async Task Connect_ToOpenSslServer_AgreesOnKeys(
        DtlsProtocols version,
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
        using PeerProcess server = await StartAsync(
            version,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_server -accept 127.0.0.1:{port} -cert {pem.Certificate} -key {pem.Key} {Suites(version, cipher)} "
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
                .Where(static s => s.ToString().StartsWith("TLS_", StringComparison.Ordinal)),
        ];
        await using DtlsConnection connection = await ConnectAsync(transport, options);

        await AssertAgreesAsync(connection, server, SrtpProtectionProfile.AeadAes128Gcm);
        await SendTextAsync(connection, "from-dtls\n");
        await server.WaitForAsync("from-dtls", Token);
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256, true)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP384, false)]
    [DataRow(DtlsProtocols.Dtls12, DtlsKeyType.Rsa2048, true)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP256, true)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP384, false)]
    [DataRow(DtlsProtocols.Dtls13, DtlsKeyType.Rsa2048, true)]
    public async Task Accept_FromOpenSslClient_AgreesOnKeys(
        DtlsProtocols version,
        DtlsKeyType keyType,
        bool cookieExchange
    )
    {
        using CertificatePair certificates = new(keyType);
        DtlsServerConnectionOptions options = certificates.ServerOptions();
        options.CookieExchange = cookieExchange;

        await AcceptAsync(version, _openSsl, certificates, options);
    }

    // OpenSSL's server sends an identity hint only when told to.
    [TestMethod]
    [OSCondition(OperatingSystems.Linux | OperatingSystems.OSX)]
    [DataRow(DtlsProtocols.Dtls12, "ECDHE-PSK-CHACHA20-POLY1305", false)]
    [DataRow(DtlsProtocols.Dtls12, "ECDHE-PSK-CHACHA20-POLY1305", true)]
    [DataRow(DtlsProtocols.Dtls12, "PSK-AES128-GCM-SHA256", false)]
    [DataRow(DtlsProtocols.Dtls12, "PSK-AES256-GCM-SHA384", true)]
    [DataRow(DtlsProtocols.Dtls13, "TLS_AES_128_GCM_SHA256", false)]
    public async Task Connect_ToOpenSslServerWithPreSharedKey_AgreesOnKeys(
        DtlsProtocols version,
        string cipher,
        bool hint
    )
    {
        int port = Loopback.FreePort();
        using PeerProcess server = await StartAsync(
            version,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_server -accept 127.0.0.1:{port} -nocert -psk {PskHex} -psk_identity {PskIdentity} "
                    + $"{Suites(version, cipher)} {(hint ? "-psk_hint anyone" : "")} "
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
    [DataRow(DtlsProtocols.Dtls12, "ECDHE-PSK-CHACHA20-POLY1305")]
    [DataRow(DtlsProtocols.Dtls12, "PSK-AES128-GCM-SHA256")]
    [DataRow(DtlsProtocols.Dtls12, "PSK-CHACHA20-POLY1305")]
    [DataRow(DtlsProtocols.Dtls13, "TLS_AES_128_GCM_SHA256")]
    public async Task Accept_FromOpenSslClientWithPreSharedKey_AgreesOnKeys(
        DtlsProtocols version,
        string cipher
    )
    {
        await using DtlsListener listener = Listen(
            new DtlsServerConnectionOptions
            {
                PreSharedKeySelector = static identity =>
                    identity.Span.SequenceEqual(_preSharedKey.Identity.Span) ? _preSharedKey : null,
                CipherSuites = PskSuites(),
            }
        );
        using PeerProcess client = await StartAsync(
            version,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_client -connect 127.0.0.1:{listener.LocalEndPoint.Port} -psk {PskHex} -psk_identity {PskIdentity} "
                    + $"{Suites(version, cipher)} -keymatexport {ExporterLabel} -keymatexportlen {KeyingMaterialLength}"
            )
        );
        await using DtlsConnection connection = await listener.AcceptConnectionAsync(Token);

        await AssertSameKeysAsync(connection, client);
        await SendTextAsync(connection, "to-openssl\n");
        await client.WaitForAsync("to-openssl", Token);
    }

    [TestMethod]
    [OSCondition(OperatingSystems.Linux | OperatingSystems.OSX)]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Connect_ToOpenSslServerWithRawPublicKeys_AgreesOnKeys(DtlsProtocols version)
    {
        using CertificatePair certificates = new();
        using PemFiles own = await PemFiles.WriteAsync(certificates.Client, Token);
        using PemFiles peer = await PemFiles.WriteAsync(certificates.Server, Token);
        int port = Loopback.FreePort();
        using PeerProcess server = await StartAsync(
            version,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_server -accept 127.0.0.1:{port} -cert {peer.Certificate} -key {peer.Key} "
                    + $"-enable_server_rpk -enable_client_rpk -Verify 1 -verify_return_error -expected-rpks {own.PublicKey} "
                    + $"-keymatexport {ExporterLabel} -keymatexportlen {KeyingMaterialLength}"
            )
        );
        await server.WaitForAsync("ACCEPT", Token);

        using ECDsa? key = certificates.Client.GetECDsaPrivateKey();
        using var transport = UdpDatagramTransport.Connect(Loopback.At(port));
        await using DtlsConnection connection = await ConnectAsync(
            transport,
            new DtlsClientConnectionOptions
            {
                AuthenticationKey = key,
                RemotePublicKeyValidationCallback = Only(certificates.Server),
            }
        );

        Assert.IsNull(connection.RemoteCertificate);
        await AssertSameKeysAsync(connection, server);
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, true)]
    [DataRow(DtlsProtocols.Dtls12, false)]
    [DataRow(DtlsProtocols.Dtls13, true)]
    [DataRow(DtlsProtocols.Dtls13, false)]
    public async Task Accept_FromOpenSslClientWithRawPublicKeys_AgreesOnKeys(
        DtlsProtocols version,
        bool cookieExchange
    )
    {
        using CertificatePair certificates = new();
        using PemFiles own = await PemFiles.WriteAsync(certificates.Server, Token);
        using PemFiles peer = await PemFiles.WriteAsync(certificates.Client, Token);
        using ECDsa? key = certificates.Server.GetECDsaPrivateKey();
        await using DtlsListener listener = Listen(
            new DtlsServerConnectionOptions
            {
                ServerAuthenticationOptions = new SslServerAuthenticationOptions
                {
                    ClientCertificateRequired = true,
                },
                AuthenticationKey = key,
                RemotePublicKeyValidationCallback = Only(certificates.Client),
                CookieExchange = cookieExchange,
            }
        );
        using PeerProcess client = await StartAsync(
            version,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_client -connect 127.0.0.1:{listener.LocalEndPoint.Port} -cert {peer.Certificate} -key {peer.Key} "
                    + $"-enable_server_rpk -enable_client_rpk -verify_return_error -expected-rpks {own.PublicKey} "
                    + $"-keymatexport {ExporterLabel} -keymatexportlen {KeyingMaterialLength}"
            )
        );
        await using DtlsConnection connection = await listener.AcceptConnectionAsync(Token);

        Assert.IsNull(connection.RemoteCertificate);
        await AssertSameKeysAsync(connection, client);
    }

    // s_server asks for the certificate when it reads a c, and s_client answers with -enable_pha.
    [TestMethod]
    [OSCondition(OperatingSystems.Linux | OperatingSystems.OSX)]
    public async Task Connect_ToOpenSslServer_AnswersWithItsCertificateLater()
    {
        using CertificatePair certificates = new();
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Server, Token);
        int port = Loopback.FreePort();
        using PeerProcess server = await StartAsync(
            DtlsProtocols.Dtls13,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_server -accept 127.0.0.1:{port} -cert {pem.Certificate} -key {pem.Key} -verify 1"
            )
        );
        await server.WaitForAsync("ACCEPT", Token);

        using var transport = UdpDatagramTransport.Connect(Loopback.At(port));
        DtlsClientConnectionOptions options = certificates.ClientOptions();
        options.SrtpProtectionProfiles = [];
        options.AllowPostHandshakeAuthentication = true;
        options.ClientAuthenticationOptions.ClientCertificates = [certificates.Client];
        await using DtlsConnection connection = await ConnectAsync(transport, options);
        await SendTextAsync(connection, "before\n");
        await server.WaitForAsync("before", Token);

        await server.WriteLineAsync("c", Token);
        await server.WaitForAsync("depth=0", Token);

        await SendTextAsync(connection, "after\n");
        await server.WaitForAsync("after", Token);
    }

    [TestMethod]
    public async Task Accept_FromOpenSslClient_AsksForItsCertificateLater()
    {
        using CertificatePair certificates = new();
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Client, Token);
        DtlsServerConnectionOptions options = certificates.ServerOptions();
        options.SrtpProtectionProfiles = [];
        options.ServerAuthenticationOptions.ClientCertificateRequired = false;
        await using DtlsListener listener = Listen(options);
        using PeerProcess client = await StartAsync(
            DtlsProtocols.Dtls13,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_client -connect 127.0.0.1:{listener.LocalEndPoint.Port} -cert {pem.Certificate} -key {pem.Key} -enable_pha"
            )
        );
        await using DtlsConnection connection = await listener.AcceptConnectionAsync(Token);
        Assert.IsNull(connection.RemoteCertificate);

        Assert.IsTrue(await connection.RequestClientCertificateAsync(Token));

        Assert.IsNotNull(connection.RemoteCertificate);
        Assert.AreEqual(certificates.Client.Thumbprint, connection.RemoteCertificate.Thumbprint);
        await SendTextAsync(connection, "to-openssl\n");
        await client.WaitForAsync("to-openssl", Token);
    }

    // The second connection resumes the session of the first (RFC 5077).
    [TestMethod]
    [OSCondition(OperatingSystems.Linux | OperatingSystems.OSX)]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Connect_ToOpenSslServerAgain_ResumesTheSession(DtlsProtocols version)
    {
        using CertificatePair certificates = new();
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Server, Token);
        int port = Loopback.FreePort();
        using PeerProcess server = await StartAsync(
            version,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_server -accept 127.0.0.1:{port} -cert {pem.Certificate} -key {pem.Key}"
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

            // DTLS 1.3 tickets come after the handshake, and before this answer.
            await server.WriteLineAsync("to-dtls", Token);
            Assert.StartsWith("to-dtls", await ReceiveTextAsync(connection));
        }
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public async Task Accept_FromOpenSslClientAgain_ResumesTheSession(DtlsProtocols version)
    {
        using CertificatePair certificates = new();
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Client, Token);
        using DtlsSessionTickets tickets = new();
        string session = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            await AcceptAsync(
                version,
                certificates,
                tickets,
                pem,
                $"-sess_out {session}",
                resumed: false
            );
            await AcceptAsync(
                version,
                certificates,
                tickets,
                pem,
                $"-sess_in {session}",
                resumed: true
            );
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

        await using (DtlsListener listener = Listen(options))
        {
            using var client = PeerProcess.Start(
                Log,
                LibreSsl,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"s_client -dtls1_2 -connect 127.0.0.1:{listener.LocalEndPoint.Port}"
                )
            );
            await Log.WaitForAsync("extended master secret", Token);
        }

        options.RequireExtendedMasterSecret = false;
        await AcceptAsync(DtlsProtocols.Dtls12, LibreSsl, certificates, options);
    }

    private static Func<PublicKey, bool> Only(X509Certificate2 certificate) =>
        key =>
            key.ExportSubjectPublicKeyInfo()
                .AsSpan()
                .SequenceEqual(certificate.PublicKey.ExportSubjectPublicKeyInfo());

    private static TlsCipherSuite[] PskSuites() =>
        [
            .. Enum.GetValues<TlsCipherSuite>()
                .Where(static s =>
                    s.ToString().Contains("PSK_", StringComparison.Ordinal)
                    || s == TlsCipherSuite.TLS_AES_128_GCM_SHA256
                ),
        ];

    // OpenSSL names the suites of the two versions in separate options.
    private static string Suites(DtlsProtocols version, string suites) =>
        (version == DtlsProtocols.Dtls13 ? "-ciphersuites " : "-cipher ") + suites;

    private static string? Homebrew() =>
        OperatingSystem.IsMacOS()
            ? new[]
            {
                "/opt/homebrew/opt/openssl/bin/openssl",
                "/opt/homebrew/opt/openssl@3/bin/openssl",
                "/usr/local/opt/openssl@3/bin/openssl",
            }.FirstOrDefault(File.Exists)
            : null;

    private async Task AcceptAsync(
        DtlsProtocols version,
        string program,
        CertificatePair certificates,
        DtlsServerConnectionOptions options
    )
    {
        using PemFiles pem = await PemFiles.WriteAsync(certificates.Client, Token);
        await using DtlsListener listener = Listen(options);
        using PeerProcess client = await StartAsync(
            version,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_client -connect 127.0.0.1:{listener.LocalEndPoint.Port} -cert {pem.Certificate} -key {pem.Key} "
                    + $"-use_srtp SRTP_AES128_CM_SHA1_80 -keymatexport {ExporterLabel} -keymatexportlen {KeyingMaterialLength}"
            ),
            program
        );
        await using DtlsConnection connection = await listener.AcceptConnectionAsync(Token);

        await AssertAgreesAsync(connection, client, SrtpProtectionProfile.Aes128CmHmacSha180);
        await SendTextAsync(connection, "to-openssl\n");
        await client.WaitForAsync("to-openssl", Token);
        await client.WriteLineAsync("to-dtls", Token);
        Assert.StartsWith("to-dtls", await ReceiveTextAsync(connection));
    }

    // Runs s_server or s_client in one version. DTLS 1.3 came with OpenSSL 4.
    private async Task<PeerProcess> StartAsync(
        DtlsProtocols version,
        string arguments,
        string? program = null
    )
    {
        program ??= _openSsl;
        arguments += version == DtlsProtocols.Dtls13 ? " -dtls1_3" : " -dtls1_2";

        // DTLS 1.3 and some of the options came with OpenSSL 4.
        string command = arguments[..arguments.IndexOf(' ', StringComparison.Ordinal)];
        using var help = PeerProcess.Start(new TestLog(), program, $"{command} -help");
        string known = await help.ReadToEndAsync(Token);
        foreach (string word in arguments.Split(' '))
        {
            if (word is ['-', ..] && !known.Contains($" {word} ", StringComparison.Ordinal))
            {
                Assert.Inconclusive($"This OpenSSL has no {word}.");
            }
        }

        return PeerProcess.Start(Log, program, arguments);
    }

    private async Task AssertAgreesAsync(
        DtlsConnection connection,
        PeerProcess peer,
        SrtpProtectionProfile profile
    )
    {
        Assert.IsNotNull(connection.SrtpKeyingMaterial);
        Assert.AreEqual(profile, connection.SrtpKeyingMaterial.Profile);

        // RFC 9325 section 4.2.1: both sides prefer X25519, and in DTLS 1.3 its hybrid where the platform has it.
        Assert.IsTrue(
            connection.NegotiatedGroup == DtlsNamedGroup.X25519
                || (
                    connection.NegotiatedProtocol == DtlsProtocols.Dtls13
                    && connection.NegotiatedGroup == DtlsNamedGroup.X25519MLKem768
                )
        );
        await AssertSameKeysAsync(connection, peer);
    }

    private async Task AcceptAsync(
        DtlsProtocols version,
        CertificatePair certificates,
        DtlsSessionTickets tickets,
        PemFiles pem,
        string session,
        bool resumed
    )
    {
        DtlsServerConnectionOptions options = certificates.ServerOptions();
        options.SrtpProtectionProfiles = [];
        options.SessionTickets = tickets;
        await using DtlsListener listener = Listen(options);
        using PeerProcess client = await StartAsync(
            version,
            string.Create(
                CultureInfo.InvariantCulture,
                $"s_client -connect 127.0.0.1:{listener.LocalEndPoint.Port} -cert {pem.Certificate} -key {pem.Key} {session}"
            )
        );
        await using DtlsConnection connection = await listener.AcceptConnectionAsync(Token);

        Assert.AreEqual(resumed, connection.IsResumed);
        Assert.IsNotNull(connection.RemoteCertificate);
        Assert.AreEqual(certificates.Client.Thumbprint, connection.RemoteCertificate.Thumbprint);
        await SendTextAsync(connection, "to-openssl\n");
        await client.WaitForAsync("to-openssl", Token);
        await client.WaitForAsync(resumed ? "Reused, TLSv1." : "New, TLSv1.", Token);
    }

    private async Task AssertSameKeysAsync(DtlsConnection connection, PeerProcess peer) =>
        Assert.AreEqual(
            await peer.WaitForAsync(KeyingMaterial, Token),
            Convert.ToHexString(Export(connection, KeyingMaterialLength))
        );
}
