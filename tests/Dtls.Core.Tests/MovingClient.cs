using System.Net;
using Dtls.Core.Protocol;
using Dtls.Core.Records;

namespace Dtls.Core.Tests;

// A connected pair whose client has an address that can change, and a server that sends where it believes the client is.
// Datagrams go only where they are addressed; those for an address without a client are kept for the test.
internal sealed class MovingClient : IDisposable
{
    public static readonly EndPoint Home = new IPEndPoint(IPAddress.Loopback, 1);
    public static readonly EndPoint Elsewhere = new IPEndPoint(IPAddress.Loopback, 2);
    public static readonly EndPoint Attacker = new IPEndPoint(IPAddress.Loopback, 3);

    private readonly AssociationPair _pair;
    private readonly ManualTimeProvider _time = new();

    public MovingClient(DtlsProtocols version, DtlsPeerAddressValidation validation)
    {
        _pair = new AssociationPair(version, Configure, Configure, time: _time);
        _pair.Connect();

        void Configure(DtlsConnectionOptions options)
        {
            options.ConnectionIdLength = 8;
            options.PeerAddressValidation = validation;
        }
    }

    public Association Client => _pair.Client.Association;

    public Association Server => _pair.Server.Association;

    public TestLog Log => _pair.Log;

    // Where the client is.
    public EndPoint Address { get; set; } = Home;

    // Where the server sends.
    public EndPoint Followed { get; private set; } = Home;

    // The client changed networks itself, and still hears the address it left.
    public bool HearsHome { get; set; }

    // Whether a datagram of the server's to this address arrives.
    public Func<EndPoint, bool> Reaches { get; set; } = static _ => true;

    // What the server sent, and where.
    public List<(EndPoint To, byte[] Datagram)> Sent { get; } = [];

    public IEnumerable<EndPoint> SentTo => Sent.Select(static sent => sent.To);

    // The next datagram of the client's, taken off the path.
    public byte[] Divert(int size = 16)
    {
        Client.Send(new byte[size]);
        Assert.IsTrue(Client.TryDequeue(out OutgoingDatagram datagram));
        byte[] taken = datagram.Memory.ToArray();
        datagram.Return();
        return taken;
    }

    public void ClientSends()
    {
        Client.Send(new byte[16]);
        Pump();
    }

    public void Pump()
    {
        bool any;
        do
        {
            any = false;
            while (Client.TryDequeue(out OutgoingDatagram datagram))
            {
                any = true;
                byte[] bytes = datagram.Memory.ToArray();
                datagram.Return();
                Arrive(bytes, Address);
            }

            any |= PumpServer();
        } while (any);
    }

    // The server's datagrams reach the client, whose answers wait.
    public bool PumpServer()
    {
        bool any = false;
        while (Server.TryDequeue(out OutgoingDatagram datagram))
        {
            any = true;
            EndPoint to = datagram.Destination ?? Followed;
            byte[] bytes = datagram.Memory.ToArray();
            datagram.Return();
            Sent.Add((to, bytes));
            bool former = HearsHome && !to.Equals(Address);
            if ((to.Equals(Address) || (former && to.Equals(Home))) && Reaches(to))
            {
                ClientReceives(bytes, former);
            }
        }

        return any;
    }

    public void ClientReceives(byte[] datagram, bool onFormerPath = false)
    {
        _pair.Client.Receive(datagram);
        _ = Client.FollowsSender(sender: null, moved: false, onFormerPath, datagram.Length);
    }

    // The client's answer that waits, taken off the path.
    public byte[] TakeAnswer()
    {
        Assert.IsTrue(Client.TryDequeue(out OutgoingDatagram datagram), Log.ToString());
        byte[] taken = datagram.Memory.ToArray();
        datagram.Return();
        return taken;
    }

    // A datagram reaches the server from an address.
    public void Arrive(byte[] datagram, EndPoint from)
    {
        _pair.Server.Receive(datagram);
        if (
            Server.FollowsSender(
                from,
                moved: !from.Equals(Followed),
                onFormerPath: false,
                datagram.Length
            )
        )
        {
            Followed = from;
        }
    }

    public void Advance(TimeSpan span)
    {
        _time.Advance(span);
        Client.OnTimer();
        Server.OnTimer();
        Pump();
    }

    public void Dispose() => _pair.Dispose();
}
