namespace Dtls.Core.Handshake;

// How a pre-shared key is used (RFC 9846 section 4.3.9): alone, or with an ephemeral key exchange.
internal enum PskKeyExchangeMode : byte
{
    KeyOnly = 0,
    KeyExchange = 1,
}
