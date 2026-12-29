namespace Dtls.Core.Protocol;

// DTLS 1.3's epochs (RFC 9147 section 6.1): handshake traffic is epoch 2, application traffic epoch 3 and one more
// for each KeyUpdate. Epoch 1 is early data, which is neither sent nor accepted.
internal static class Epochs13
{
    public const ushort Handshake = 2;
    public const ushort Application = 3;
}
