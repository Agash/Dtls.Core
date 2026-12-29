namespace Dtls.Core;

/// <summary>The kind of key a self-signed certificate is made with.</summary>
public enum DtlsKeyType
{
    /// <summary>ECDSA on P-256, what WebRTC implementations use.</summary>
    EcdsaP256,

    /// <summary>ECDSA on P-384.</summary>
    EcdsaP384,

    /// <summary>RSA with a 2048-bit key.</summary>
    Rsa2048,
}
