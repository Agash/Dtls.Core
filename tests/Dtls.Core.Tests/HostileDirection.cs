namespace Dtls.Core.Tests;

// One direction of a hostile path.
internal sealed class HostileDirection(string name, TestLog log)
{
    private readonly Lock _lock = new();
    private Func<byte[], bool>? _dropFirst;

    // Puts a datagram on the path as the sending side would.
    public Action<byte[]> Deliver { get; set; } = static _ => { };

    // Sees every datagram.
    public Action<byte[]> Observe { get; set; } = static _ => { };

    // What goes in place of a datagram; the same array leaves it alone.
    public Func<byte[], byte[]> Rewrite { get; set; } = static datagram => datagram;

    // The forgeries that accompany a datagram.
    public Func<byte[], byte[][]> Forge { get; set; } = static _ => [];

    // Forgeries arrive before the genuine datagram instead of after it.
    public bool ForgeriesFirst { get; set; }

    // Drops the first datagram that matches, once.
    public void DropFirst(Func<byte[], bool> match)
    {
        lock (_lock)
        {
            _dropFirst = match;
        }
    }

    // The path's filter: every datagram is delivered from here, in the attacker's order.
    public bool Arrives(byte[] datagram)
    {
        lock (_lock)
        {
            Observe(datagram);
            if (_dropFirst?.Invoke(datagram) == true)
            {
                _dropFirst = null;
                log.AppendLine($"{name}: dropped {DatagramText.Describe(datagram)}");
                return false;
            }

            byte[] sent = Rewrite(datagram);
            byte[][] forgeries = Forge(datagram);
            foreach (
                byte[] next in (byte[][])(
                    ForgeriesFirst ? [.. forgeries, sent] : [sent, .. forgeries]
                )
            )
            {
                log.AppendLine(
                    $"{name}: {(ReferenceEquals(next, datagram) ? "genuine" : "forged")} {DatagramText.Describe(next)}"
                );
                Deliver(next);
            }

            return false;
        }
    }
}
