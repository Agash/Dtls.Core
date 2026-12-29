using Dtls.Core.Crypto;

namespace Dtls.Core.Protocol;

// What a server takes from a DTLS 1.3 ClientHello: the suite, the pre-shared key if it uses one, the group and share of
// the key exchange, and the group it would rather have. There is no group when a pre-shared key is used alone.
internal readonly record struct Choice13(
    CipherSuiteInfo Suite,
    SelectedPsk? Psk,
    DtlsNamedGroup Group,
    byte[]? Share,
    DtlsNamedGroup WantedGroup
)
{
    public bool UsesKeyExchange => Psk is null || Group != default || WantedGroup != default;
}
