#pragma warning disable CA1506 // The sample shows the whole flow in one place.
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core;

// A DTLS-SRTP handshake between two connections over loopback UDP, published as Native AOT: the
// program fails unless both sides agree on the keys and data crosses in both directions.
using X509Certificate2 clientCertificate = DtlsCertificates.CreateSelfSigned();
using X509Certificate2 serverCertificate = DtlsCertificates.CreateSelfSigned();
using Socket serverSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
using Socket clientSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
serverSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
clientSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
await clientSocket.ConnectAsync(
    serverSocket.LocalEndPoint ?? throw new InvalidOperationException()
);
await serverSocket.ConnectAsync(
    clientSocket.LocalEndPoint ?? throw new InvalidOperationException()
);
using UdpDatagramTransport clientTransport = new(clientSocket);
using UdpDatagramTransport serverTransport = new(serverSocket);
using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30), TimeProvider.System);

DtlsServerConnectionOptions serverOptions = new()
{
    ServerAuthenticationOptions = new SslServerAuthenticationOptions
    {
        ServerCertificate = serverCertificate,
        ClientCertificateRequired = true,
        RemoteCertificateValidationCallback = DtlsFingerprint
            .Compute(clientCertificate)
            .CreateValidationCallback(),
    },
    SrtpProtectionProfiles = [SrtpProtectionProfile.AeadAes128Gcm],
};
DtlsClientConnectionOptions clientOptions = new()
{
    ClientAuthenticationOptions = new SslClientAuthenticationOptions
    {
        ClientCertificates = [clientCertificate],
        RemoteCertificateValidationCallback = DtlsFingerprint
            .Compute(serverCertificate)
            .CreateValidationCallback(),
    },
    SrtpProtectionProfiles = [SrtpProtectionProfile.AeadAes128Gcm],
};

ValueTask<DtlsConnection> accepting = DtlsConnection.AcceptAsync(
    serverTransport,
    serverOptions,
    timeout.Token
);
await using DtlsConnection client = await DtlsConnection.ConnectAsync(
    clientTransport,
    clientOptions,
    timeout.Token
);
await using DtlsConnection server = await accepting;

if (
    client.SrtpKeyingMaterial is not { } clientKeys
    || server.SrtpKeyingMaterial is not { } serverKeys
    || !clientKeys.ClientMasterKey.Span.SequenceEqual(serverKeys.ClientMasterKey.Span)
)
{
    await Console.Error.WriteLineAsync("The two sides exported different SRTP keys.");
    return 1;
}

byte[] buffer = new byte[2048];
await client.SendAsync("ping"u8.ToArray(), timeout.Token);
int length = await server.ReceiveAsync(buffer, timeout.Token);
await server.SendAsync(buffer.AsMemory(0, length), timeout.Token);
length = await client.ReceiveAsync(buffer, timeout.Token);
if (!buffer.AsSpan(0, length).SequenceEqual("ping"u8))
{
    await Console.Error.WriteLineAsync("The data did not come back.");
    return 1;
}

Console.WriteLine($"DTLS-SRTP over loopback: {client.NegotiatedCipherSuite}, {clientKeys.Profile}");
return 0;
