namespace Dtls.Core.Crypto;

// What a DTLS 1.2 cipher suite authenticates the server with.
internal enum AuthenticationKind
{
    Ecdsa,
    Rsa,
    PreSharedKey,
}
