namespace Dtls.Core;

/// <summary>
/// How a connection with connection IDs makes sure a peer's new address receives before it sends there
/// (RFC 9146 section 6), when the peer's records start arriving from somewhere else, as after a NAT
/// rebinding or a move from Wi-Fi to cellular. Only an <see cref="IMobileDatagramTransport"/> moves.
/// </summary>
public enum DtlsPeerAddressValidation
{
    /// <summary>
    /// The enhanced return routability check (RFC 9853 section 5.2): the old address is asked first, and a peer that
    /// still answers there is not followed, which stops someone who copies its datagrams and delivers them faster
    /// from taking its place. Once the old address is silent, for three round trips, or says that the peer has left
    /// it, the new one is sent a challenge, and the connection moves there when the answer comes back from it.
    /// Offered with connection IDs; a peer that does not take part is not followed.
    /// </summary>
    ReturnRoutabilityCheck,

    /// <summary>
    /// The basic return routability check (RFC 9853 section 5.1): only the new address is sent a challenge. It moves
    /// sooner, and trusts that nobody between the peers relays their datagrams.
    /// </summary>
    BasicReturnRoutabilityCheck,

    /// <summary>
    /// The application validates addresses itself (ICE consent, CoAP Echo), so the connection moves to
    /// a new address at once.
    /// </summary>
    Application,
}
