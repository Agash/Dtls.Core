using Dtls.Core.Protocol;
using Dtls.Core.Records;

namespace Dtls.Core.Tests;

// A client and a server association joined without a network: Pump delivers what they queue until neither has more, and
// Advance moves their clock. Everything happens in the caller's order, so nothing here waits or races.
internal sealed class AssociationPair : IDisposable
{
    private readonly CertificatePair _certificates;
    private readonly bool _ownsCertificates;
    private readonly ManualTimeProvider _time;

    public AssociationPair(
        DtlsProtocols version,
        Action<DtlsConnectionOptions>? client = null,
        Action<DtlsConnectionOptions>? server = null,
        KeyUsageLimits? clientLimits = null,
        KeyUsageLimits? serverLimits = null,
        DtlsKeyType keyType = DtlsKeyType.EcdsaP256,
        CertificatePair? certificates = null,
        ManualTimeProvider? time = null
    )
    {
        _certificates = certificates ?? new CertificatePair(keyType);
        _ownsCertificates = certificates is null;
        _time = time ?? new ManualTimeProvider();
        DtlsClientConnectionOptions clientOptions = _certificates.ClientOptions();
        DtlsServerConnectionOptions serverOptions = _certificates.ServerOptions();
        clientOptions.EnabledProtocols = version;
        serverOptions.EnabledProtocols = version;
        client?.Invoke(clientOptions);
        server?.Invoke(serverOptions);
        Client = new Peer(ProtocolSettings.ForClient(clientOptions, Log, _time), Log, clientLimits);
        Server = new Peer(ProtocolSettings.ForServer(serverOptions, Log, _time), Log, serverLimits);
    }

    public TestLog Log { get; } = new();

    public Peer Client { get; }

    public Peer Server { get; }

    public void Connect()
    {
        Client.Association.Start();
        Server.Association.Start();
        Pump();
        Assert.AreEqual(AssociationState.Connected, Client.Association.State, Log.ToString());
        Assert.AreEqual(AssociationState.Connected, Server.Association.State, Log.ToString());
    }

    public void Pump()
    {
        bool any;
        do
        {
            any = Client.DeliverTo(Server);
            any |= Server.DeliverTo(Client);
        } while (any);
    }

    // Moves the clock, runs what is due and delivers it.
    public void Advance(TimeSpan span)
    {
        _time.Advance(span);
        Client.Association.OnTimer();
        Server.Association.OnTimer();
        Pump();
    }

    // Data crosses in both directions.
    public void Talk()
    {
        foreach ((Peer from, Peer to) in new[] { (Client, Server), (Server, Client) })
        {
            byte[] message = Guid.NewGuid().ToByteArray();
            from.Association.Send(message);
            Pump();
            Assert.AreSequenceEqual(message, to.Received[^1], Log.ToString());
        }
    }

    public void Dispose()
    {
        Client.Dispose();
        Server.Dispose();
        if (_ownsCertificates)
        {
            _certificates.Dispose();
        }
    }

    internal sealed class Peer : IDisposable
    {
        private readonly ProtocolSettings _settings;

        public Peer(ProtocolSettings settings, TestLog log, KeyUsageLimits? limits)
        {
            _settings = settings;
            Context = new HandshakeContext(settings, this, log, limits);
            Association = new Association(Context);
        }

        public HandshakeContext Context { get; }

        public Association Association { get; }

        public (ushort Read, ushort Write) Epochs => (Context.Reader.Epoch, Context.Writer.Epoch);

        // The application data that has arrived.
        public List<byte[]> Received { get; } = [];

        // Says which of the datagrams this side sends arrive; all of them by default.
        public Func<byte[], bool> Arrives { get; set; } = static _ => true;

        // Every datagram this side has sent.
        public List<byte[]> Sent { get; } = [];

        public bool DeliverTo(Peer other)
        {
            bool any = false;
            while (Association.TryDequeue(out OutgoingDatagram datagram))
            {
                any = true;
                byte[] bytes = datagram.Memory.ToArray();
                datagram.Return();
                Sent.Add(bytes);
                if (Arrives(bytes))
                {
                    other.Receive(bytes);
                }
            }

            return any;
        }

        public void Receive(byte[] datagram)
        {
            byte[] opened = [.. datagram];
            List<Range> data = [];
            Association.Receive(opened, data);
            Received.AddRange(data.Select(range => opened[range]));
        }

        public void Dispose()
        {
            Association.Dispose();
            _settings.Dispose();
        }
    }
}
