using System.Net;
using System.Net.Sockets;

namespace Dtls.Core.Tests;

// UDP sockets on this machine.
internal static class Loopback
{
    public static IPEndPoint At(int port) => new(IPAddress.Loopback, port);

    // A socket on a port of its own, or on the one given.
    public static Socket Bind(int port = 0)
    {
        Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(At(port));
        return socket;
    }

    public static IPEndPoint Address(Socket socket) =>
        socket.LocalEndPoint as IPEndPoint
        ?? throw new InvalidOperationException("The socket is not bound.");

    // A port a peer program can listen on.
    public static int FreePort()
    {
        using Socket probe = Bind();
        return Address(probe).Port;
    }
}
