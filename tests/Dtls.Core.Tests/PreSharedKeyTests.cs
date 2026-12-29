using System.Net.Security;
using System.Security.Cryptography;

namespace Dtls.Core.Tests;

// Handshakes authenticated by a key both sides hold already.
[TestClass]
public sealed class PreSharedKeyTests(TestContext testContext) : ConnectionTest(testContext)
{
    private const string Identity = "sensor-7";

    private static readonly byte[] _secret = RandomNumberGenerator.GetBytes(32);

    private static readonly DtlsPreSharedKey _key = new(Identity, _secret);

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, true, true)]
    [DataRow(DtlsProtocols.Dtls12, false, false)]
    [DataRow(DtlsProtocols.Dtls13, true, true)]
    [DataRow(DtlsProtocols.Dtls13, false, false)]
    [DataRow(DtlsProtocols.Dtls13, false, true)]
    public async Task Handshake_SharedKey_NeedsNoCertificate(
        DtlsProtocols version,
        bool serverHasCertificate,
        bool cookieExchange
    )
    {
        await using ConnectionPair pair = await ConnectAsync(
            version,
            client: static o => o.PreSharedKeys = [_key],
            server: o =>
            {
                o.PreSharedKeySelector = Knows(_key);
                o.CookieExchange = cookieExchange;
                if (!serverHasCertificate)
                {
                    o.ServerAuthenticationOptions = new SslServerAuthenticationOptions();
                }
            }
        );

        AssertUses(_key, pair);
        Assert.AreNotEqual(default, pair.Client.NegotiatedGroup);
        await TalkAsync(pair);
    }

    [TestMethod]
    [DataRow(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
    [DataRow(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384)]
    [DataRow(TlsCipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256)]
    [DataRow(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256)]
    [DataRow(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256)]
    [DataRow(TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
    [DataRow(TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384)]
    [DataRow(TlsCipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256)]
    [DataRow(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM)]
    [DataRow(TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM)]
    [DataRow(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8)]
    [DataRow(TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM_8)]
    public async Task Handshake_EachDtls12Suite_ConnectsAndCarriesData(TlsCipherSuite suite)
    {
        string name = suite.ToString();
        if (name.Contains("CCM", StringComparison.Ordinal) && !AesCcm.IsSupported)
        {
            Assert.Inconclusive("AES-CCM is not supported on this platform.");
        }

        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls12,
            o => o.CipherSuites = [suite],
            static o => o.PreSharedKeys = [_key],
            static o => o.PreSharedKeySelector = Knows(_key)
        );

        AssertUses(_key, pair);
        Assert.AreEqual(suite, pair.Client.NegotiatedCipherSuite);
        Assert.AreEqual(
            name.StartsWith("TLS_PSK_", StringComparison.Ordinal),
            pair.Client.NegotiatedGroup == default
        );
        await TalkAsync(pair);
    }

    // Suites without a key exchange let whoever learns the key later read what was recorded: only a name in the options
    // brings them in.
    [TestMethod]
    public async Task Handshake_ServerTakesOnlySuitesWithoutKeyExchange_FailsUnlessTheClientNamesThem()
    {
        (DtlsException client, _) = await FailAsync(
            new DatagramPair(),
            static o => o.EnabledProtocols = DtlsProtocols.Dtls12,
            static o => o.PreSharedKeys = [_key],
            static o =>
            {
                o.PreSharedKeySelector = Knows(_key);
                o.CipherSuites = [TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256];
            }
        );

        Assert.AreEqual(DtlsAlert.HandshakeFailure, client.Alert);
    }

    // Only when both sides ask for it; otherwise an ephemeral key exchange joins in.
    [TestMethod]
    [DataRow(true, true, true)]
    [DataRow(true, true, false)]
    [DataRow(true, false, true)]
    [DataRow(true, false, false)]
    [DataRow(false, true, false)]
    public async Task Handshake_KeyAlone_TakesBothSides(
        bool clientAsks,
        bool serverAsks,
        bool cookieExchange
    )
    {
        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls13,
            client: o =>
            {
                o.PreSharedKeys = [_key];
                o.UsePreSharedKeyAlone = clientAsks;
            },
            server: o =>
            {
                o.PreSharedKeySelector = Knows(_key);
                o.UsePreSharedKeyAlone = serverAsks;
                o.CookieExchange = cookieExchange;
            }
        );

        AssertUses(_key, pair);
        Assert.AreEqual(clientAsks && serverAsks, pair.Client.NegotiatedGroup == default);
        await TalkAsync(pair);
    }

    // RFC 9846 section 4.3.11: keys the server does not know are ignored, and a key goes only with a suite of its hash.
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task Handshake_SeveralKeysOffered_UsesTheOneTheServerKnows(bool cookieExchange)
    {
        DtlsPreSharedKey known = new("known", _secret) { HashAlgorithm = HashAlgorithmName.SHA384 };

        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls13,
            client: o => o.PreSharedKeys = [_key, known],
            server: o =>
            {
                o.PreSharedKeySelector = Knows(known);
                o.CookieExchange = cookieExchange;
            }
        );

        AssertUses(known, pair);
        Assert.AreEqual(TlsCipherSuite.TLS_AES_256_GCM_SHA384, pair.Client.NegotiatedCipherSuite);
        await TalkAsync(pair);
    }

    [TestMethod]
    public async Task Handshake_UnknownKey_FallsBackToCertificates()
    {
        await using ConnectionPair pair = await ConnectAsync(
            DtlsProtocols.Dtls13,
            client: static o => o.PreSharedKeys = [_key],
            server: static o => o.PreSharedKeySelector = static _ => null
        );

        AssertAgree(pair);
        Assert.IsNull(pair.Client.PreSharedKeyIdentity);
        Assert.IsNull(pair.Server.PreSharedKeyIdentity);
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void Handshake_UnknownKeyAndNoCertificate_TellsTheClient(DtlsProtocols version)
    {
        using AssociationPair pair = new(
            version,
            static o => ((DtlsClientConnectionOptions)o).PreSharedKeys = [_key],
            static o =>
            {
                var server = (DtlsServerConnectionOptions)o;
                server.PreSharedKeySelector = static _ => null;
                server.ServerAuthenticationOptions = new SslServerAuthenticationOptions();
            }
        );

        pair.Client.Association.Start();
        pair.Server.Association.Start();
        pair.Pump();

        Assert.AreEqual(
            DtlsAlert.UnknownPskIdentity,
            Assert.IsInstanceOfType<DtlsException>(pair.Client.Association.Error).Alert,
            pair.Log.ToString()
        );
    }

    // RFC 9846 section 4.3.11: the binder shows it before the key is used.
    [TestMethod]
    public async Task Handshake_AnotherKeyUnderTheSameIdentity_FailsBothSides()
    {
        (DtlsException client, DtlsException server) = await FailAsync(
            new DatagramPair(),
            client: static o => o.PreSharedKeys = [new DtlsPreSharedKey(Identity, new byte[32])],
            server: static o => o.PreSharedKeySelector = Knows(_key)
        );

        Assert.AreEqual(DtlsAlert.DecryptError, client.Alert);
        Assert.IsTrue(client.IsRemote);
        Assert.AreEqual(DtlsAlert.DecryptError, server.Alert);
    }

    // DTLS 1.2 has no binder: what the other key protects does not authenticate, and is dropped as a forgery would be.
    [TestMethod]
    public void Handshake12_AnotherKeyUnderTheSameIdentity_DoesNotConnect()
    {
        using AssociationPair pair = new(
            DtlsProtocols.Dtls12,
            static o =>
                ((DtlsClientConnectionOptions)o).PreSharedKeys = [
                    new DtlsPreSharedKey(Identity, new byte[32]),
                ],
            static o => ((DtlsServerConnectionOptions)o).PreSharedKeySelector = Knows(_key)
        );

        pair.Client.Association.Start();
        pair.Server.Association.Start();
        pair.Pump();
        pair.Advance(TimeSpan.FromSeconds(30));

        Assert.IsInstanceOfType<TimeoutException>(pair.Client.Association.Error);
        Assert.IsInstanceOfType<TimeoutException>(pair.Server.Association.Error);
        Assert.IsGreaterThan(0, pair.Server.Association.Statistics.AuthenticationFailures);
    }

    // RFC 9846 section 4.3.11: the binders cover what comes before them, so nothing may come after.
    [TestMethod]
    public void Receive_KeysNotInTheLastExtension_IsRefused()
    {
        using AssociationPair pair = new(
            DtlsProtocols.Dtls13,
            static o => ((DtlsClientConnectionOptions)o).PreSharedKeys = [_key],
            static o => ((DtlsServerConnectionOptions)o).PreSharedKeySelector = Knows(_key)
        );
        pair.Client.Association.Start();
        pair.Server.Association.Start();
        pair.Client.Arrives = static _ => false;
        pair.Pump();

        pair.Server.Receive(
            HelloDatagram.Rewrite(pair.Client.Sent[^1], static hello =>
                hello with
                {
                    Extensions = hello.Extensions.Add(0xFAFA, []),
                }
            )
        );
        pair.Pump();

        Assert.IsEmpty(pair.Server.Sent);
        Assert.Contains("pre_shared_key is not the last extension", pair.Log.ToString());
    }

    [TestMethod]
    public void Constructor_NothingInAKey_IsRefused()
    {
        _ = Assert.ThrowsExactly<ArgumentException>(static () => new DtlsPreSharedKey("", _secret));
        _ = Assert.ThrowsExactly<ArgumentException>(static () =>
            new DtlsPreSharedKey("a", default)
        );
        _ = Assert.ThrowsExactly<ArgumentException>(static () =>
            new DtlsPreSharedKey("a", _secret) { HashAlgorithm = HashAlgorithmName.SHA1 }
        );
    }

    private static Func<ReadOnlyMemory<byte>, DtlsPreSharedKey?> Knows(DtlsPreSharedKey key) =>
        identity => identity.Span.SequenceEqual(key.Identity.Span) ? key : null;

    private static void AssertUses(DtlsPreSharedKey key, ConnectionPair pair)
    {
        AssertSameKeys(pair);
        foreach (DtlsConnection side in new[] { pair.Client, pair.Server })
        {
            Assert.IsNull(side.RemoteCertificate);
            Assert.IsNotNull(side.PreSharedKeyIdentity);
            Assert.AreSequenceEqual(
                key.Identity.ToArray(),
                side.PreSharedKeyIdentity.Value.ToArray()
            );
        }
    }
}
