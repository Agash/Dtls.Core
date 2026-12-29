using System.Collections.Immutable;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Dtls.Core.Protocol;

// Everything the protocol engine needs, resolved once from a client's or a server's options.
internal sealed class ProtocolSettings : IDisposable
{
    private ProtocolSettings(
        DtlsConnectionOptions options,
        DtlsRole role,
        ILoggerFactory? defaultLoggerFactory,
        TimeProvider? defaultTimeProvider
    )
    {
        Role = role;
        Protocols = options.EnabledProtocols;
        MaximumDatagramSize = options.MaximumDatagramSize;
        ConnectionIdLength = options.ConnectionIdLength;
        PeerAddressValidation = options.PeerAddressValidation;
        RecordSizeLimit = options.RecordSizeLimit;
        HandshakeTimeout = options.HandshakeTimeout;
        InitialRetransmissionTimeout = options.InitialRetransmissionTimeout;
        MaximumHandshakeMessageSize = options.MaximumHandshakeMessageSize;
        ReceiveQueueCapacity = options.ReceiveQueueCapacity;
        ReceiveQueueFullMode = options.ReceiveQueueFullMode;
        RequireExtendedMasterSecret = options.RequireExtendedMasterSecret;
        UsePskAlone = options.UsePreSharedKeyAlone;
        SrtpProfiles = [.. options.SrtpProtectionProfiles.Distinct()];
        TimeProvider = options.TimeProvider ?? defaultTimeProvider ?? TimeProvider.System;
        LoggerFactory = options.LoggerFactory ?? defaultLoggerFactory ?? NullLoggerFactory.Instance;
    }

    public DtlsRole Role { get; }

    // What this side can authenticate with: its raw public key before its certificate.
    public ImmutableArray<LocalCredential> Credentials { get; private init; } = [];

    // What the peer may authenticate with, most preferred first.
    public ImmutableArray<CertificateType> AcceptedCertificateTypes { get; private init; }

    // Where a client keeps sessions to resume; null when it resumes none.
    public DtlsSessionCache? SessionCache { get; private init; }

    // What a server makes tickets with; null when it issues none.
    public DtlsSessionTickets? SessionTickets { get; private init; }

    // The server's name; empty when the client has none for it.
    public string TargetHost { get; private init; } = "";

    // The keys a client offers.
    public ImmutableArray<DtlsPreSharedKey> PreSharedKeys { get; private init; } = [];

    // How a server finds the key a client names; null when it takes none.
    public Func<ReadOnlyMemory<byte>, DtlsPreSharedKey?>? PreSharedKeySelector
    {
        get;
        private init;
    }

    // DTLS 1.3 uses a pre-shared key without an ephemeral key exchange when the peer agrees.
    public bool UsePskAlone { get; }

    // The DTLS 1.2 suites.
    public ImmutableArray<CipherSuiteInfo> CipherSuites { get; private init; }

    // The DTLS 1.3 suites.
    public ImmutableArray<CipherSuiteInfo> CipherSuites13 { get; private init; }

    // The versions enabled that have suites to use.
    public DtlsProtocols Protocols =>
        (CipherSuites.IsEmpty ? DtlsProtocols.None : field & DtlsProtocols.Dtls12)
        | (CipherSuites13.IsEmpty ? DtlsProtocols.None : field & DtlsProtocols.Dtls13);

    public bool Allows12 => Protocols.HasFlag(DtlsProtocols.Dtls12);

    public bool Allows13 => Protocols.HasFlag(DtlsProtocols.Dtls13);

    public required RemoteCertificateValidator Validator { get; init; }

    public bool AllowPostHandshakeAuthentication { get; private init; }

    public bool ClientCertificateRequired { get; private init; }

    public bool CookieExchange { get; private init; }

    public bool SendPostQuantumKeyShare { get; private init; }

    public ImmutableArray<SslApplicationProtocol> ApplicationProtocols { get; private init; } = [];

    public int MaximumDatagramSize { get; }

    public int? ConnectionIdLength { get; }

    public DtlsPeerAddressValidation PeerAddressValidation { get; }

    public int RecordSizeLimit { get; }

    public TimeSpan HandshakeTimeout { get; }

    public TimeSpan InitialRetransmissionTimeout { get; }

    public int MaximumHandshakeMessageSize { get; }

    public int ReceiveQueueCapacity { get; }

    public System.Threading.Channels.BoundedChannelFullMode ReceiveQueueFullMode { get; }

    public bool RequireExtendedMasterSecret { get; }

    public ImmutableArray<SrtpProtectionProfile> SrtpProfiles { get; }

    public TimeProvider TimeProvider { get; }

    public ILoggerFactory LoggerFactory { get; }

    // The defaults are the application's services, for what the options leave unset.
    public static ProtocolSettings ForClient(
        DtlsClientConnectionOptions options,
        ILoggerFactory? defaultLoggerFactory,
        TimeProvider? defaultTimeProvider
    )
    {
        options.Validate();
        SslClientAuthenticationOptions ssl = options.ClientAuthenticationOptions;
        ImmutableArray<LocalCredential> credentials = Available(options, () =>
            LocalCredential.From(ssl.ClientCertificateContext, FirstWithKey(ssl.ClientCertificates))
        );
        bool psk = options.PreSharedKeys.Count > 0;

        return new ProtocolSettings(
            options,
            DtlsRole.Client,
            defaultLoggerFactory,
            defaultTimeProvider
        )
        {
            Credentials = credentials,
            AcceptedCertificateTypes = Accepted(
                options,
                ssl.RemoteCertificateValidationCallback,
                ssl.CertificateChainPolicy
            ),
            SessionCache = ssl.AllowTlsResume ? options.SessionCache : null,
            TargetHost = ssl.TargetHost ?? "",
            PreSharedKeys = [.. options.PreSharedKeys],
            CipherSuites = Usable(options, psk, tls13: false, static _ => true),
            CipherSuites13 = Usable(options, psk, tls13: true, static _ => true),
            Validator = new RemoteCertificateValidator(
                ssl.RemoteCertificateValidationCallback,
                ssl.CertificateChainPolicy,
                ssl.CertificateRevocationCheckMode,
                ssl.TargetHost,
                validatingServer: true,
                options.RemotePublicKeyValidationCallback
            ),
            AllowPostHandshakeAuthentication = options.AllowPostHandshakeAuthentication,
            SendPostQuantumKeyShare = options.SendPostQuantumKeyShare,
            ApplicationProtocols = [.. ssl.ApplicationProtocols ?? []],
        }.Checked();
    }

    public static ProtocolSettings ForServer(
        DtlsServerConnectionOptions options,
        ILoggerFactory? defaultLoggerFactory,
        TimeProvider? defaultTimeProvider
    )
    {
        options.Validate();
        SslServerAuthenticationOptions ssl = options.ServerAuthenticationOptions;
        ImmutableArray<LocalCredential> credentials = Available(options, () =>
            LocalCredential.From(ssl.ServerCertificateContext, ssl.ServerCertificate)
        );
        bool psk = options.PreSharedKeySelector is not null;

        return new ProtocolSettings(
            options,
            DtlsRole.Server,
            defaultLoggerFactory,
            defaultTimeProvider
        )
        {
            Credentials = credentials,
            AcceptedCertificateTypes = Accepted(
                options,
                ssl.RemoteCertificateValidationCallback,
                ssl.CertificateChainPolicy
            ),
            SessionTickets = ssl.AllowTlsResume ? options.SessionTickets : null,
            PreSharedKeySelector = options.PreSharedKeySelector,
            CipherSuites = Usable(options, psk, tls13: false, authentication =>
                credentials.Any(credential => credential.Authentication == authentication)
            ),
            CipherSuites13 = Usable(options, psk, tls13: true, static _ => true),
            Validator = new RemoteCertificateValidator(
                ssl.RemoteCertificateValidationCallback,
                ssl.CertificateChainPolicy,
                ssl.CertificateRevocationCheckMode,
                targetHost: null,
                validatingServer: false,
                options.RemotePublicKeyValidationCallback
            ),
            ClientCertificateRequired = ssl.ClientCertificateRequired,
            CookieExchange = options.CookieExchange,
            ApplicationProtocols = [.. ssl.ApplicationProtocols ?? []],
        }.Checked();
    }

    public void Dispose()
    {
        foreach (LocalCredential credential in Credentials)
        {
            credential.Dispose();
        }
    }

    private static ImmutableArray<LocalCredential> Available(
        DtlsConnectionOptions options,
        Func<LocalCredential?> certificate
    )
    {
        ImmutableArray<LocalCredential>.Builder credentials =
            ImmutableArray.CreateBuilder<LocalCredential>();
        if (options.AuthenticationKey is { } key)
        {
            credentials.Add(LocalCredential.From(key));
        }

        if (certificate() is { } own)
        {
            credentials.Add(own);
        }

        return credentials.ToImmutable();
    }

    // An application that pins raw public keys does not mean to take any certificate a public authority has issued, so
    // certificates are accepted next to them only when it says how it validates those.
    private static ImmutableArray<CertificateType> Accepted(
        DtlsConnectionOptions options,
        RemoteCertificateValidationCallback? callback,
        X509ChainPolicy? policy
    )
    {
        if (options.RemotePublicKeyValidationCallback is null)
        {
            return [CertificateType.X509];
        }

        return callback is null && policy is null
            ? [CertificateType.RawPublicKey]
            : [CertificateType.RawPublicKey, CertificateType.X509];
    }

    // The suites of one version this side can use: implemented, run by the platform, and in DTLS 1.2, where a suite names
    // what authenticates the server, authenticated by something there is. A client offers both kinds of certificate, as
    // the server's decides. DTLS 1.3 suites name no authentication.
    private static ImmutableArray<CipherSuiteInfo> Usable(
        DtlsConnectionOptions options,
        bool preSharedKeys,
        bool tls13,
        Func<AuthenticationKind, bool> usesCertificate
    )
    {
        IEnumerable<TlsCipherSuite> requested = options.CipherSuites
            ??
            [
                .. CipherSuiteInfo.Default13,
                .. CipherSuiteInfo.DefaultPreSharedKey,
                .. CipherSuiteInfo.Default,
            ];
        ImmutableArray<CipherSuiteInfo>.Builder usable =
            ImmutableArray.CreateBuilder<CipherSuiteInfo>();
        foreach (TlsCipherSuite suite in requested.Distinct())
        {
            if (
                CipherSuiteInfo.TryGet(suite, out CipherSuiteInfo info)
                && info.IsSupported
                && info.Tls13 == tls13
                && (
                    tls13
                    || (
                        info.Authentication == AuthenticationKind.PreSharedKey
                            ? preSharedKeys
                            : usesCertificate(info.Authentication)
                    )
                )
            )
            {
                usable.Add(info);
            }
        }

        return usable.ToImmutable();
    }

    private static X509Certificate2? FirstWithKey(X509CertificateCollection? certificates) =>
        certificates?.OfType<X509Certificate2>().FirstOrDefault(static c => c.HasPrivateKey);

    // Fails when no enabled version has a suite to use.
    private ProtocolSettings Checked() =>
        Protocols != DtlsProtocols.None
            ? this
            : throw new ArgumentException(
                "None of the cipher suites can be used with this certificate or pre-shared key and these DTLS versions on this platform.",
                "options"
            );
}
