using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;

namespace Dtls.Core;

/// <summary>
/// What a DTLS connection needs besides its authentication options: the path's datagram size, the
/// handshake's timing, and DTLS-SRTP.
/// </summary>
public abstract class DtlsConnectionOptions
{
    private protected DtlsConnectionOptions() { }

    /// <summary>
    /// Gets or sets the largest datagram sent: the path MTU less the IP and UDP headers. 1200 bytes by default, the
    /// size WebRTC assumes every path carries. The connection lowers it when the path refuses a datagram as too large.
    /// </summary>
    public int MaximumDatagramSize { get; set; } = 1200;

    /// <summary>
    /// Gets or sets the length of the connection ID this side asks the peer to put in every protected record it sends
    /// (RFC 9146; RFC 9147 section 9), so the association survives a change of the peer's address, such as a NAT
    /// rebinding. 0 offers the extension without asking for one, which still lets a peer that wants one get it (RFC
    /// 9147 recommends offering it); null does not offer it.
    /// </summary>
    public int? ConnectionIdLength { get; set; } = 0;

    /// <summary>
    /// Gets or sets how a new address of the peer is checked before the connection sends there, once connection IDs
    /// let it recognise the peer anywhere (RFC 9146 section 6). The return routability check by default.
    /// </summary>
    public DtlsPeerAddressValidation PeerAddressValidation { get; set; } =
        DtlsPeerAddressValidation.ReturnRoutabilityCheck;

    /// <summary>
    /// Gets or sets the most plaintext this side takes in a protected record (RFC 8449), advertised to the peer: 64
    /// to 16384 bytes, the protocol maximum by default. A constrained receiver sets less.
    /// </summary>
    public int RecordSizeLimit { get; set; } = 1 << 14;

    /// <summary>Gets or sets how long the handshake may take before it fails; 30 seconds by default.</summary>
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets or sets how long a flight waits for its answer before it is sent again; each retransmission doubles it,
    /// up to a minute (RFC 6347 section 4.2.4.1). One second by default.
    /// </summary>
    public TimeSpan InitialRetransmissionTimeout { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Gets or sets the SRTP protection profiles for DTLS-SRTP (RFC 5764), most preferred first. When not empty the
    /// handshake must agree on one of them, and <see cref="DtlsConnection.SrtpKeyingMaterial"/> holds the keys it
    /// exports; when empty, DTLS-SRTP is not offered.
    /// </summary>
    public IReadOnlyList<SrtpProtectionProfile> SrtpProtectionProfiles { get; set; } = [];

    /// <summary>
    /// Gets or sets the DTLS versions the handshake may agree on; DTLS 1.2 and 1.3 by default. The highest both sides
    /// allow is used, and a server that allows 1.3 marks a 1.2 handshake so a client that allows 1.3 detects an
    /// attacker forcing it down (RFC 9846 section 4.2.3).
    /// </summary>
    public DtlsProtocols EnabledProtocols { get; set; } =
        DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;

    /// <summary>
    /// Gets or sets the cipher suites offered or accepted, most preferred first; null for the defaults (for DTLS 1.2
    /// the ECDHE suites with AES-GCM, ChaCha20-Poly1305 and AES-CCM, those for pre-shared keys first when there are any;
    /// for DTLS 1.3 the same ciphers). Suites Dtls.Core does not implement, the platform cannot run, or the certificate cannot
    /// sign for are left out.
    /// </summary>
    public IReadOnlyList<TlsCipherSuite>? CipherSuites { get; set; }

    /// <summary>
    /// Gets or sets the private key this side authenticates with by its public key alone, without a certificate (a raw
    /// public key, RFC 7250): ECDSA P-256 or P-384, or RSA. The peer must know the key and accept raw public keys; one
    /// that does not gets the certificate, when there is one too. The key stays the caller's to dispose. Null by default.
    /// </summary>
    public AsymmetricAlgorithm? AuthenticationKey { get; set; }

    /// <summary>
    /// Gets or sets the check whether a raw public key (RFC 7250) is the one the peer should have; null by default, which
    /// accepts none. It is all that authenticates the peer, so it has to compare the key with one it knows. With it, a
    /// peer's certificate is accepted only when <c>RemoteCertificateValidationCallback</c> or
    /// <c>CertificateChainPolicy</c> of the authentication options is set as well.
    /// </summary>
    public Func<PublicKey, bool>? RemotePublicKeyValidationCallback { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether DTLS 1.3 uses a pre-shared key without an ephemeral key exchange when the
    /// peer agrees to it (psk_ke, RFC 9846 section 4.3.9), which saves a constrained device the computation. Whoever
    /// learns the key later can then read recorded connections. False by default, which never does. DTLS 1.2 does the
    /// same with the <c>TLS_PSK_WITH_</c> suites, which are used only when <see cref="CipherSuites"/> names them.
    /// </summary>
    public bool UsePreSharedKeyAlone { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the extended master secret (RFC 7627) is required, which binds the
    /// keys to the whole handshake. Every current DTLS implementation offers it. True by default.
    /// </summary>
    public bool RequireExtendedMasterSecret { get; set; } = true;

    /// <summary>
    /// Gets or sets how many received application data records wait for <see cref="DtlsConnection.ReceiveAsync"/>;
    /// 256 by default. The connection reads the transport whether or not the application does, so a full queue drops
    /// records as a full socket buffer drops datagrams, and counts them in <see
    /// cref="DtlsConnectionStatistics.ApplicationRecordsDropped"/>.
    /// </summary>
    public int ReceiveQueueCapacity { get; set; } = 256;

    /// <summary>
    /// Gets or sets which record a full receive queue drops: <see cref="BoundedChannelFullMode.DropWrite"/> (the
    /// one arriving, the default) or <see cref="BoundedChannelFullMode.DropOldest"/> (the oldest waiting, which suits
    /// live media) or <see cref="BoundedChannelFullMode.DropNewest"/>. <see cref="BoundedChannelFullMode.Wait"/> is
    /// not allowed: the connection never stops reading.
    /// </summary>
    public BoundedChannelFullMode ReceiveQueueFullMode { get; set; } =
        BoundedChannelFullMode.DropWrite;

    /// <summary>Gets or sets the largest handshake message accepted from the peer; 64 KiB by default.</summary>
    public int MaximumHandshakeMessageSize { get; set; } = 64 * 1024;

    /// <summary>Gets or sets the clock for retransmission and timeouts; the system clock when null.</summary>
    public TimeProvider? TimeProvider { get; set; }

    /// <summary>Gets or sets where the connection logs its handshake and failures; nowhere when null.</summary>
    public ILoggerFactory? LoggerFactory { get; set; }

    private protected void ValidateCommon()
    {
        // An IPv4 path carries at least 576-byte datagrams; below 256 not even a ClientHello fits.
        if (MaximumDatagramSize is < 256 or > 65507)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaximumDatagramSize),
                MaximumDatagramSize,
                "A datagram size must be between 256 and 65507 bytes."
            );
        }

        if (ConnectionIdLength is < 0 or > 255)
        {
            throw new ArgumentOutOfRangeException(
                nameof(ConnectionIdLength),
                ConnectionIdLength,
                "A connection ID is 0 to 255 bytes."
            );
        }

        if (RecordSizeLimit is < 64 or > 1 << 14)
        {
            throw new ArgumentOutOfRangeException(
                nameof(RecordSizeLimit),
                RecordSizeLimit,
                "A record size limit is 64 to 16384 bytes."
            );
        }

        if (HandshakeTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HandshakeTimeout),
                HandshakeTimeout,
                "The handshake timeout must be positive."
            );
        }

        if (InitialRetransmissionTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(InitialRetransmissionTimeout),
                InitialRetransmissionTimeout,
                "The retransmission timeout must be positive."
            );
        }

        if (MaximumHandshakeMessageSize < 1024)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaximumHandshakeMessageSize),
                MaximumHandshakeMessageSize,
                "Handshake messages of at least 1024 bytes must be accepted."
            );
        }

        ArgumentNullException.ThrowIfNull(SrtpProtectionProfiles);
        ArgumentOutOfRangeException.ThrowIfLessThan(ReceiveQueueCapacity, 1);
        if (
            ReceiveQueueFullMode
            is not (
                BoundedChannelFullMode.DropWrite
                or BoundedChannelFullMode.DropOldest
                or BoundedChannelFullMode.DropNewest
            )
        )
        {
            throw new ArgumentOutOfRangeException(
                nameof(ReceiveQueueFullMode),
                ReceiveQueueFullMode,
                "A DTLS connection never stops reading: a full receive queue must drop."
            );
        }

        if (
            (EnabledProtocols & (DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13)) == DtlsProtocols.None
        )
        {
            throw new ArgumentOutOfRangeException(
                nameof(EnabledProtocols),
                EnabledProtocols,
                "At least one of DTLS 1.2 and DTLS 1.3 must be enabled."
            );
        }
    }
}
