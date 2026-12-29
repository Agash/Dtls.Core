using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// One side's run through a handshake, or its start until the hellos have chosen the version. It is given the peer's
// messages in order and sends this side's flights.
internal abstract class HandshakeFlow(HandshakeContext context) : IDisposable
{
    // Where the handshake is; going back forgets the messages since.
    public virtual HandshakePosition Position { get; set; }

    // What the finished handshake leaves the connection; null until it has finished.
    public ConnectionSecrets? Result { get; protected set; }

    protected HandshakeContext Context { get; } = context;

    protected ProtocolSettings Settings => Context.Settings;

    protected Negotiated Negotiated => Context.Negotiated;

    // Takes the peer's next message; returns what takes the one after it.
    public abstract HandshakeFlow Receive(HandshakeMessage message);

    public abstract void Dispose();
}
