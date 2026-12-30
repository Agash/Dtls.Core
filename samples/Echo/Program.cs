#pragma warning disable CA1506 // The sample shows the whole flow in one place.
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Dtls.Core;

// A server that sends back what its clients send, and a client for it:
//
//     Echo server 5684
//     Echo client 127.0.0.1:5684 "sha-256 AB:CD:..."
//
// The server makes a certificate at each start and prints its fingerprint, which tells the client that it talks to
// this server and no other.
using CancellationTokenSource stop = new();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stop.Cancel();
};

try
{
    switch (args)
    {
        case ["server", string port]:
            await ServeAsync(int.Parse(port, CultureInfo.InvariantCulture), stop.Token);
            return 0;
        case ["client", string address, string fingerprint]:
            await TalkAsync(
                IPEndPoint.Parse(address),
                DtlsFingerprint.Parse(fingerprint),
                stop.Token
            );
            return 0;
        default:
            await Console.Error.WriteLineAsync(
                "Echo server <port> | client <address:port> <fingerprint>"
            );
            return 1;
    }
}
catch (OperationCanceledException) when (stop.IsCancellationRequested)
{
    // Ctrl+C.
    return 0;
}

static async Task ServeAsync(int port, CancellationToken cancellationToken)
{
    using X509Certificate2 certificate = DtlsCertificates.CreateSelfSigned();
    using DtlsSessionTickets tickets = new();
    await using var listener = DtlsListener.Listen(
        new DtlsListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Any, port),
            ConnectionOptions = new DtlsServerConnectionOptions
            {
                ServerAuthenticationOptions = new SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate,
                },

                // A client whose address changes keeps its connection, and one that comes back resumes its session.
                ConnectionIdLength = 8,
                SessionTickets = tickets,
            },
        }
    );
    Console.WriteLine("Listening on " + listener.LocalEndPoint);
    Console.WriteLine("Fingerprint: " + DtlsFingerprint.Compute(certificate));

    while (true)
    {
        DtlsConnection connection = await listener.AcceptConnectionAsync(cancellationToken);
        _ = EchoAsync(connection, cancellationToken);
    }
}

static async Task EchoAsync(DtlsConnection connection, CancellationToken cancellationToken)
{
    await using (connection)
    {
        Console.WriteLine(
            $"{connection.RemoteEndPoint} connected with {connection.NegotiatedProtocol}"
        );
        byte[] buffer = new byte[ushort.MaxValue];
        try
        {
            while (await connection.ReceiveAsync(buffer, cancellationToken) is int length and not 0)
            {
                await connection.SendAsync(buffer.AsMemory(0, length), cancellationToken);
            }

            Console.WriteLine($"{connection.RemoteEndPoint} left");
        }
        catch (Exception error) when (error is IOException or OperationCanceledException)
        {
            Console.WriteLine($"{connection.RemoteEndPoint}: {error.Message}");
        }
    }
}

static async Task TalkAsync(
    IPEndPoint server,
    DtlsFingerprint fingerprint,
    CancellationToken cancellationToken
)
{
    // Bound rather than connected, so that it goes on when this machine's address changes.
    using var transport = UdpDatagramTransport.Bind(server);
    await using DtlsConnection connection = await DtlsConnection.ConnectAsync(
        transport,
        new DtlsClientConnectionOptions
        {
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = fingerprint.CreateValidationCallback(),
            },
        },
        cancellationToken
    );
    Console.WriteLine($"Connected with {connection.NegotiatedCipherSuite}. An empty line ends it.");

    byte[] buffer = new byte[ushort.MaxValue];
    while (await Console.In.ReadLineAsync(cancellationToken) is { Length: > 0 } line)
    {
        await connection.SendAsync(Encoding.UTF8.GetBytes(line), cancellationToken);

        // DTLS does not repeat a datagram that is lost, so nothing may come back.
        using CancellationTokenSource patience = new(TimeSpan.FromSeconds(2), TimeProvider.System);
        try
        {
            int length = await connection.ReceiveAsync(buffer, patience.Token);
            Console.WriteLine(Encoding.UTF8.GetString(buffer, 0, length));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            Console.WriteLine("(lost)");
        }
    }
}
