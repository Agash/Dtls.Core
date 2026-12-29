namespace Dtls.Core;

/// <summary>The groups a connection's key exchange runs on.</summary>
public enum DtlsNamedGroup : ushort
{
    /// <summary>No group: the handshake has not chosen one.</summary>
    None = 0,

    /// <summary>ECDHE on NIST P-256 (RFC 8422).</summary>
    Secp256r1 = 23,

    /// <summary>ECDHE on NIST P-384 (RFC 8422).</summary>
    Secp384r1 = 24,

    /// <summary>ECDHE on Curve25519 (RFC 7748).</summary>
    X25519 = 29,

    /// <summary>X25519 together with ML-KEM-768, which also withstands a quantum computer (RFC 10024, DTLS 1.3).</summary>
    X25519MLKem768 = 0x11EC,
}
