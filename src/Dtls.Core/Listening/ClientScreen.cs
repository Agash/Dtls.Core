using System.Net;
using Dtls.Core.Protocol;
using Dtls.Core.Records;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Listening;

// A client that has not proven its address. A ClientHello that comes whole is answered and forgotten; the parts of a
// fragmented one are kept until it is complete.
internal sealed class ClientScreen : IDisposable
{
    // More than a ClientHello has.
    private const int MaximumParts = 16;

    private readonly Association _association;
    private readonly bool _exchangesCookies;
    private readonly List<byte[]> _datagrams = [];

    public ClientScreen(
        ProtocolSettings settings,
        CookieSecrets secrets,
        SocketAddress address,
        ILogger logger
    )
    {
        Address = address;
        _exchangesCookies = settings.CookieExchange;
        Cookies = new CookieProtector(secrets, address.Buffer[..address.Size]);
        _association = new Association(
            new HandshakeContext(settings, this, logger, cookies: Cookies),
            screensOnly: true
        );
    }

    public SocketAddress Address { get; }

    public CookieProtector Cookies { get; }

    // The client returned its cookie, or needs none: then the first part of its ClientHello will do.
    public bool IsProven =>
        _exchangesCookies ? _association.AddressProven : ClientRandom.Length > 0;

    // The ClientHello is not complete yet, and worth waiting for.
    public bool IsIncomplete =>
        _association is { HoldsPart: true, State: AssociationState.Handshaking }
        && _datagrams.Count < MaximumParts;

    // The random of the ClientHello, once its first part is here.
    public byte[] ClientRandom { get; private set; } = [];

    // The datagrams the ClientHello came in, which its connection reads again.
    public IReadOnlyList<byte[]> Datagrams => _datagrams;

    public void Receive(ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> random)
    {
        _datagrams.Add(datagram.ToArray());
        if (!random.IsEmpty)
        {
            ClientRandom = random.ToArray();
        }

        if (_exchangesCookies)
        {
            _association.Receive(datagram.ToArray(), []);
        }
    }

    public bool TryDequeue(out OutgoingDatagram answer) => _association.TryDequeue(out answer);

    public void Dispose() => _association.Dispose();
}
