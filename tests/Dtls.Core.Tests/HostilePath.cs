namespace Dtls.Core.Tests;

// An in-memory path an attacker sits on: it can watch, rewrite, drop and forge datagrams in both directions.
internal sealed class HostilePath
{
    public HostilePath(TestLog log)
    {
        ToServer = new HostileDirection("client to server", log);
        ToClient = new HostileDirection("server to client", log);
        Pair = new DatagramPair((_, d) => ToServer.Arrives(d), (_, d) => ToClient.Arrives(d));
        ToServer.Deliver = Pair.Client.Inject;
        ToClient.Deliver = Pair.Server.Inject;
    }

    public DatagramPair Pair { get; }

    public HostileDirection ToServer { get; }

    public HostileDirection ToClient { get; }
}
