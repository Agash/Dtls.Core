using System.Globalization;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Dtls.Core.Crypto;

namespace Dtls.Core.Tests;

// Handshakes with wolfSSL's example client and server, which speak DTLS 1.3 (few implementations do)
// as well as 1.2. DTLS_WOLFSSL_EXAMPLES names wolfSSL's examples directory, built with --enable-dtls13
// --enable-srtp --enable-dtlscid --enable-aesccm --enable-psk --enable-session-ticket --enable-postauth; without it the tests are inconclusive. Each side authenticates the
// other: wolfSSL trusts the peer's self-signed certificate as its CA.
[TestClass]
[TestCategory("Interop")]
public sealed partial class WolfSslInteropTests(TestContext testContext) : InteropTest(testContext)
{
    private const int KeyingMaterialLength = 60;
    private const DtlsProtocols Both = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;

    // wolfSSL's -v: 4 is DTLS 1.3 only, 3 is DTLS 1.2 only, d accepts either and prefers 1.3.
    private const string Only13 = "4";
    private const string Only12 = "3";
    private const string Either = "d";

    // What the example client says, and the example server's answer.
    private const string ClientGreeting = "hello wolfssl!";
    private const string ServerGreeting = "I hear you fa shizzle!";

    // The CID wolfSSL asks for with --cid.
    private const string WolfSslCid = "wolfcid1";

    [GeneratedRegex(
        @"Exported key material: (?<value>[0-9A-F]+)",
        RegexOptions.ExplicitCapture,
        1000
    )]
    private static partial Regex KeyingMaterial { get; }

    [TestMethod]
    [DataRow(Only13, Both, DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP256)]
    [DataRow(Only13, Both, DtlsProtocols.Dtls13, DtlsKeyType.Rsa2048)]
    [DataRow(Only12, Both, DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256)]
    [DataRow(Only12, DtlsProtocols.Dtls12, DtlsProtocols.Dtls12, DtlsKeyType.Rsa2048)]
    [DataRow(Either, Both, DtlsProtocols.Dtls13, DtlsKeyType.EcdsaP256)]
    [DataRow(Either, DtlsProtocols.Dtls12, DtlsProtocols.Dtls12, DtlsKeyType.EcdsaP256)]
    public Task Connect_ToWolfSslServer_AgreesOnKeys(
        string version,
        DtlsProtocols enabled,
        DtlsProtocols expected,
        DtlsKeyType keyType
    ) =>
        ConnectAsync(
            $"-v {version}",
            options => options.EnabledProtocols = enabled,
            connection =>
            {
                Assert.AreEqual(expected, connection.NegotiatedProtocol);
                Assert.AreEqual(DtlsNamedGroup.X25519, connection.NegotiatedGroup, "offered first");
            },
            keyType
        );

    [TestMethod]
    [DataRow(Only13, Both, DtlsProtocols.Dtls13, true)]
    [DataRow(Only13, Both, DtlsProtocols.Dtls13, false)]
    [DataRow(Only12, Both, DtlsProtocols.Dtls12, true)]
    [DataRow(Only12, DtlsProtocols.Dtls12, DtlsProtocols.Dtls12, false)]
    [DataRow(Either, Both, DtlsProtocols.Dtls13, true)]
    [DataRow(Either, DtlsProtocols.Dtls12, DtlsProtocols.Dtls12, true)]
    public Task Accept_FromWolfSslClient_AgreesOnKeys(
        string version,
        DtlsProtocols enabled,
        DtlsProtocols expected,
        bool cookieExchange
    ) =>
        AcceptAsync(
            $"-v {version}",
            options =>
            {
                options.EnabledProtocols = enabled;
                options.CookieExchange = cookieExchange;
            },
            connection =>
            {
                Assert.AreEqual(expected, connection.NegotiatedProtocol);

                // wolfSSL's DTLS 1.3 client sends a P-256 share, which this server takes rather than ask
                // again (RFC 9846 section 4.3.8).
                Assert.IsTrue(KeyExchange13.IsSupported(connection.NegotiatedGroup));
            }
        );

    // AES-CCM against a peer that implements it: RFC 7251's suites in DTLS 1.2, and TLS_AES_128_CCM_SHA256
    // in DTLS 1.3 with its record numbers masked by AES-ECB (RFC 9147 section 4.2.3).
    [TestMethod]
    [DataRow(Only13, "TLS13-AES128-CCM-SHA256", TlsCipherSuite.TLS_AES_128_CCM_SHA256)]
    [DataRow(Only12, "ECDHE-ECDSA-AES128-CCM", TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM)]
    [DataRow(Only12, "ECDHE-ECDSA-AES128-CCM-8", TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8)]
    public Task Connect_ToWolfSslServer_WithAesCcm(
        string version,
        string cipher,
        TlsCipherSuite expected
    )
    {
        if (!AesCcm.IsSupported)
        {
            Assert.Inconclusive("AES-CCM is not supported on this platform.");
        }

        return ConnectAsync(
            $"-v {version} -l {cipher}",
            options =>
            {
                options.EnabledProtocols = Both;
                options.CipherSuites = [expected];
            },
            connection => Assert.AreEqual(expected, connection.NegotiatedCipherSuite)
        );
    }

    // RFC 9846 section 4.7.2: with -Q the example server asks for the certificate once it has the greeting, and with -d
    // not in the handshake. It reads on only when the answer satisfies it.
    [TestMethod]
    public Task Connect_ToWolfSslServer_AnswersWithItsCertificateLater() =>
        ConnectAsync(
            $"-v {Only13} -d -Q",
            static options => options.AllowPostHandshakeAuthentication = true,
            static _ => { },
            afterwards: async (connection, server) =>
            {
                await SendTextAsync(connection, "still here");
                await server.WaitForAsync("still here", Token);
            }
        );

    [TestMethod]
    public Task Accept_FromWolfSslClient_AsksForItsCertificateLater() =>
        AcceptAsync(
            $"-v {Only13} -Q",
            static options => options.ServerAuthenticationOptions.ClientCertificateRequired = false,
            static connection => Assert.IsNull(connection.RemoteCertificate),
            afterGreeting: async connection =>
            {
                Assert.IsTrue(await connection.RequestClientCertificateAsync(Token));
                Assert.IsNotNull(connection.RemoteCertificate);
            }
        );

    // RFC 10024 over DTLS 1.3. wolfSSL's --pqc makes its server insist on the group, which this side only
    // names, so it asks for the share. (It drops a first ClientHello that needs two datagrams.)
    [TestMethod]
    public Task Connect_ToWolfSslServerWithPostQuantumGroup_AgreesOnKeys()
    {
        RequirePostQuantumGroup();
        return ConnectAsync(
            $"-v {Only13} --pqc X25519MLKEM768",
            static _ => { },
            static connection =>
                Assert.AreEqual(DtlsNamedGroup.X25519MLKem768, connection.NegotiatedGroup)
        );
    }

    // wolfSSL's client leaves the share out of its first ClientHello, so this side asks for it, with its cookie
    // exchange and without.
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public Task Accept_FromWolfSslClientWithPostQuantumGroup_AgreesOnKeys(bool cookieExchange)
    {
        RequirePostQuantumGroup();
        return AcceptAsync(
            $"-v {Only13} --pqc X25519MLKEM768",
            options => options.CookieExchange = cookieExchange,
            static connection =>
                Assert.AreEqual(DtlsNamedGroup.X25519MLKem768, connection.NegotiatedGroup)
        );
    }

    // Connection IDs both ways (RFC 9146, RFC 9147 section 9): wolfSSL asks for its own CID with --cid,
    // this side for an 8-byte one; application data then crosses in records carrying each.
    [TestMethod]
    [DataRow(Only13, DtlsProtocols.Dtls13)]
    [DataRow(Only12, DtlsProtocols.Dtls12)]
    public Task Connect_ToWolfSslServerWithConnectionIds_CarriesData(
        string version,
        DtlsProtocols expected
    ) =>
        ConnectAsync($"-v {version} --cid {WolfSslCid}", AskForConnectionIds, connection =>
            AssertConnectionIds(connection, expected)
        );

    [TestMethod]
    [DataRow(Only13, DtlsProtocols.Dtls13)]
    [DataRow(Only12, DtlsProtocols.Dtls12)]
    public Task Accept_FromWolfSslClientWithConnectionIds_CarriesData(
        string version,
        DtlsProtocols expected
    ) =>
        AcceptAsync($"-v {version} --cid {WolfSslCid}", AskForConnectionIds, connection =>
            AssertConnectionIds(connection, expected)
        );

    // wolfSSL's examples have one identity built in, with one key for DTLS 1.3 and another for DTLS 1.2. In DTLS 1.3
    // theirs goes with the hash of the cipher suite named; -K takes the key without a key exchange.
    [TestMethod]
    [DataRow(Only13, "TLS13-AES256-GCM-SHA384", false)]
    [DataRow(Only13, "TLS13-AES128-GCM-SHA256", false)]
    [DataRow(Only13, "TLS13-AES128-GCM-SHA256", true)]
    [DataRow(Only12, "ECDHE-PSK-AES128-GCM-SHA256", false)]
    [DataRow(Only12, "PSK-CHACHA20-POLY1305", true)]
    public Task Connect_ToWolfSslServerWithPreSharedKey_AgreesOnKeys(
        string version,
        string cipher,
        bool alone
    )
    {
        DtlsPreSharedKey key = PreSharedKey(version, cipher);
        return ConnectAsync(
            $"-v {version} -l {cipher} -s {(alone && version == Only13 ? "-K" : "")}",
            options =>
            {
                options.EnabledProtocols = Both;
                options.PreSharedKeys = [key];
                options.UsePreSharedKeyAlone = alone;
                options.CipherSuites = PreSharedKeySuites();
            },
            connection => AssertPreSharedKey(connection, alone)
        );
    }

    [TestMethod]
    [DataRow(Only13, "TLS13-AES256-GCM-SHA384", false, true)]
    [DataRow(Only13, "TLS13-AES128-GCM-SHA256", false, false)]
    [DataRow(Only13, "TLS13-AES128-GCM-SHA256", true, true)]
    [DataRow(Only12, "ECDHE-PSK-AES128-GCM-SHA256", false, true)]
    [DataRow(Only12, "PSK-CHACHA20-POLY1305", true, true)]
    public Task Accept_FromWolfSslClientWithPreSharedKey_AgreesOnKeys(
        string version,
        string cipher,
        bool alone,
        bool cookieExchange
    )
    {
        DtlsPreSharedKey key = PreSharedKey(version, cipher);
        return AcceptAsync(
            $"-v {version} -l {cipher} -s {(alone && version == Only13 ? "-K" : "")}",
            options =>
            {
                options.EnabledProtocols = Both;
                options.PreSharedKeySelector = identity =>
                    identity.Span.StartsWith(key.Identity.Span) ? key : null;
                options.UsePreSharedKeyAlone = alone;
                options.CipherSuites = PreSharedKeySuites();
                options.CookieExchange = cookieExchange;
            },
            connection => AssertPreSharedKey(connection, alone)
        );
    }

    // With -r the example server takes two connections, and the example client makes a second one, that resume the
    // session.
    [TestMethod]
    [DataRow(Only13)]
    [DataRow(Only12)]
    public async Task Connect_ToWolfSslServerAgain_ResumesTheSession(string version)
    {
        using CertificatePair certificates = new();
        using PemFiles own = await PemFiles.WriteAsync(certificates.Client, Token);
        using PemFiles peer = await PemFiles.WriteAsync(certificates.Server, Token);
        int port = Loopback.FreePort();
        using PeerProcess server = Start(
            "server",
            string.Create(CultureInfo.InvariantCulture, $"-p {port} -v {version} -r"),
            peer,
            own
        );
        DtlsSessionCache cache = new();
        for (int i = 0; i < 2; i++)
        {
            using var transport = UdpDatagramTransport.Connect(Loopback.At(port));
            DtlsClientConnectionOptions options = certificates.ClientOptions();
            options.SrtpProtectionProfiles = [SrtpProtectionProfile.Aes128CmHmacSha180];
            options.SessionCache = cache;
            await using DtlsConnection connection = await ConnectAsync(transport, options);

            Assert.AreEqual(i > 0, connection.IsResumed);
            await SendTextAsync(connection, ClientGreeting);
            Assert.StartsWith(ServerGreeting, await ReceiveTextAsync(connection));
        }
    }

    [TestMethod]
    [DataRow(Only13, true)]
    [DataRow(Only13, false)]
    [DataRow(Only12, true)]
    public async Task Accept_FromWolfSslClientAgain_ResumesTheSession(
        string version,
        bool cookieExchange
    )
    {
        using CertificatePair certificates = new();
        using PemFiles own = await PemFiles.WriteAsync(certificates.Server, Token);
        using PemFiles peer = await PemFiles.WriteAsync(certificates.Client, Token);
        using DtlsSessionTickets tickets = new();
        int port = Loopback.FreePort();

        // Bound before the client starts, so that its first datagram finds a socket.
        using ListeningTransport first = new(port);
        using PeerProcess client = Start(
            "client",
            string.Create(CultureInfo.InvariantCulture, $"-h 127.0.0.1 -p {port} -v {version} -r"),
            peer,
            own
        );
        await AcceptOneAsync(first, resumed: false);
        first.Dispose();
        using ListeningTransport second = new(port);
        await AcceptOneAsync(second, resumed: true);

        async Task AcceptOneAsync(ListeningTransport listening, bool resumed)
        {
            DtlsServerConnectionOptions options = certificates.ServerOptions();
            options.SrtpProtectionProfiles = [SrtpProtectionProfile.Aes128CmHmacSha180];
            options.SessionTickets = tickets;
            options.CookieExchange = cookieExchange;
            await using DtlsConnection connection = await AcceptAsync(listening, options);

            Assert.AreEqual(resumed, connection.IsResumed);
            _ = await ReceiveTextAsync(connection);
            await SendTextAsync(connection, ServerGreeting);
        }
    }

    private static DtlsPreSharedKey PreSharedKey(string version, string cipher) =>
        new(
            "Client_identity",
            version == Only13
                ? Convert.FromHexString(string.Concat(Enumerable.Repeat("0123456789ABCDEF", 4)))
                : [0x1A, 0x2B, 0x3C, 0x4D]
        )
        {
            HashAlgorithm = cipher.EndsWith("SHA384", StringComparison.Ordinal)
                ? HashAlgorithmName.SHA384
                : HashAlgorithmName.SHA256,
        };

    private static TlsCipherSuite[] PreSharedKeySuites() =>
        [
            TlsCipherSuite.TLS_AES_128_GCM_SHA256,
            TlsCipherSuite.TLS_AES_256_GCM_SHA384,
            TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
            TlsCipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
        ];

    private static void AssertPreSharedKey(DtlsConnection connection, bool alone)
    {
        Assert.IsNotNull(connection.PreSharedKeyIdentity);
        Assert.IsNull(connection.RemoteCertificate);
        Assert.AreEqual(alone, connection.NegotiatedGroup == default);
    }

    private static void AskForConnectionIds(DtlsConnectionOptions options)
    {
        options.EnabledProtocols = Both;
        options.ConnectionIdLength = 8;
    }

    private static void AssertConnectionIds(DtlsConnection connection, DtlsProtocols expected)
    {
        Assert.AreEqual(expected, connection.NegotiatedProtocol);
        Assert.AreEqual(WolfSslCid, Encoding.ASCII.GetString(connection.RemoteConnectionId.Span));
        Assert.HasCount(8, connection.LocalConnectionId);
    }

    private static void RequirePostQuantumGroup()
    {
        if (!KeyExchange13.IsSupported(DtlsNamedGroup.X25519MLKem768))
        {
            Assert.Inconclusive("This platform has no ML-KEM.");
        }
    }

    private async Task ConnectAsync(
        string arguments,
        Action<DtlsClientConnectionOptions> configure,
        Action<DtlsConnection> check,
        DtlsKeyType keyType = DtlsKeyType.EcdsaP256,
        Func<DtlsConnection, PeerProcess, Task>? afterwards = null
    )
    {
        using CertificatePair certificates = new(keyType);
        using PemFiles own = await PemFiles.WriteAsync(certificates.Client, Token);
        using PemFiles peer = await PemFiles.WriteAsync(certificates.Server, Token);
        int port = Loopback.FreePort();
        using PeerProcess server = Start(
            "server",
            string.Create(CultureInfo.InvariantCulture, $"-p {port} {arguments}"),
            peer,
            own
        );
        using var transport = UdpDatagramTransport.Connect(Loopback.At(port));
        DtlsClientConnectionOptions options = certificates.ClientOptions();
        options.SrtpProtectionProfiles = [SrtpProtectionProfile.Aes128CmHmacSha180];
        configure(options);

        await using DtlsConnection connection = await ConnectAsync(transport, options);

        check(connection);
        await AssertSameKeysAsync(connection, server);
        await SendTextAsync(connection, ClientGreeting);
        Assert.StartsWith(ServerGreeting, await ReceiveTextAsync(connection));
        if (afterwards is not null)
        {
            await afterwards(connection, server);
        }
    }

    private async Task AcceptAsync(
        string arguments,
        Action<DtlsServerConnectionOptions> configure,
        Action<DtlsConnection> check,
        Func<DtlsConnection, Task>? afterGreeting = null
    )
    {
        using CertificatePair certificates = new();
        using PemFiles own = await PemFiles.WriteAsync(certificates.Server, Token);
        using PemFiles peer = await PemFiles.WriteAsync(certificates.Client, Token);
        using ListeningTransport transport = new();
        using PeerProcess client = Start(
            "client",
            string.Create(
                CultureInfo.InvariantCulture,
                $"-h 127.0.0.1 -p {transport.Port} {arguments}"
            ),
            peer,
            own
        );
        DtlsServerConnectionOptions options = certificates.ServerOptions();
        options.SrtpProtectionProfiles = [SrtpProtectionProfile.Aes128CmHmacSha180];
        configure(options);

        await using DtlsConnection connection = await AcceptAsync(transport, options);

        check(connection);
        await AssertSameKeysAsync(connection, client);
        Assert.StartsWith(ClientGreeting, await ReceiveTextAsync(connection));
        if (afterGreeting is not null)
        {
            await afterGreeting(connection);
        }

        await SendTextAsync(connection, ServerGreeting);
        await client.WaitForAsync(ServerGreeting, Token);
    }

    private async Task AssertSameKeysAsync(DtlsConnection connection, PeerProcess peer) =>
        Assert.AreEqual(
            await peer.WaitForAsync(KeyingMaterial, Token),
            Convert.ToHexString(Export(connection, KeyingMaterialLength))
        );

    private PeerProcess Start(string program, string arguments, PemFiles peer, PemFiles trusted)
    {
        string? examples = Environment.GetEnvironmentVariable("DTLS_WOLFSSL_EXAMPLES");
        if (examples is null)
        {
            Assert.Inconclusive("DTLS_WOLFSSL_EXAMPLES names no wolfSSL examples directory.");
        }

        // The examples run from wolfSSL's source root, where they look for their files.
        // Line-buffered stdout: the examples print what the test waits for, and a pipe would hold it.
        return PeerProcess.Start(
            Log,
            "stdbuf",
            $"-oL {Path.Combine(examples, program, program)} -u {arguments} -c {peer.Certificate} -k {peer.Key} "
                + $"-A {trusted.Certificate} --srtp SRTP_AES128_CM_SHA1_80",
            Path.GetDirectoryName(Path.GetFullPath(examples)) ?? ""
        );
    }
}
