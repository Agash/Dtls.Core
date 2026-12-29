using System.Diagnostics.CodeAnalysis;
using System.Security.Authentication;

namespace Dtls.Core.Tests;

// A test that connects a client and a server and prints what both logged when it fails. Every wait ends with the test's
// own time limit (testconfig.json).
public abstract class ConnectionTest(TestContext testContext)
{
    protected CancellationToken Token => testContext.CancellationToken;

    private protected TestLog Log { get; } = new();

    [TestCleanup]
    public void PrintLog()
    {
        if (testContext.CurrentTestOutcome != UnitTestOutcome.Passed)
        {
            testContext.WriteLine(Log.ToString());
        }
    }

    // Both sides agreed on the same parameters and keys, and on each other's certificate.
    private protected static void AssertAgree(ConnectionPair pair)
    {
        AssertSameKeys(pair);
        Assert.IsNotNull(pair.Client.RemoteCertificate);
        Assert.IsNotNull(pair.Server.RemoteCertificate);
        Assert.AreEqual(
            pair.Certificates.Server.Thumbprint,
            pair.Client.RemoteCertificate.Thumbprint
        );
        Assert.AreEqual(
            pair.Certificates.Client.Thumbprint,
            pair.Server.RemoteCertificate.Thumbprint
        );
    }

    // Both sides agreed on the same parameters and keys.
    private protected static void AssertSameKeys(ConnectionPair pair)
    {
        (DtlsConnection client, DtlsConnection server) = (pair.Client, pair.Server);
        Assert.AreEqual(client.NegotiatedProtocol, server.NegotiatedProtocol);
        Assert.AreEqual(client.NegotiatedCipherSuite, server.NegotiatedCipherSuite);
        Assert.AreEqual(client.NegotiatedGroup, server.NegotiatedGroup);

        Assert.IsNotNull(client.SrtpKeyingMaterial);
        Assert.IsNotNull(server.SrtpKeyingMaterial);
        (SrtpKeyingMaterial ours, SrtpKeyingMaterial theirs) = (
            client.SrtpKeyingMaterial,
            server.SrtpKeyingMaterial
        );
        Assert.AreEqual(SrtpProtectionProfile.AeadAes128Gcm, ours.Profile);
        Assert.AreEqual(ours.Profile, theirs.Profile);
        AssertSame(ours.ClientMasterKey, theirs.ClientMasterKey);
        AssertSame(ours.ClientMasterSalt, theirs.ClientMasterSalt);
        AssertSame(ours.ServerMasterKey, theirs.ServerMasterKey);
        AssertSame(ours.ServerMasterSalt, theirs.ServerMasterSalt);
        Assert.AreNotSequenceEqual(ours.ClientMasterKey.ToArray(), ours.ServerMasterKey.ToArray());

        byte[] clientExport = new byte[40];
        byte[] serverExport = new byte[40];
        client.ExportKeyingMaterial("EXPORTER-test", [1, 2, 3], clientExport);
        server.ExportKeyingMaterial("EXPORTER-test", [1, 2, 3], serverExport);
        Assert.AreSequenceEqual(clientExport, serverExport);

        static void AssertSame(ReadOnlyMemory<byte> a, ReadOnlyMemory<byte> b) =>
            Assert.AreSequenceEqual(a.ToArray(), b.ToArray());
    }

    private protected Task<ConnectionPair> ConnectAsync(
        DtlsProtocols version,
        Action<DtlsConnectionOptions>? both = null,
        Action<DtlsClientConnectionOptions>? client = null,
        Action<DtlsServerConnectionOptions>? server = null,
        DtlsKeyType keyType = DtlsKeyType.EcdsaP256
    ) => ConnectAsync(new DatagramPair(), version, both, client, server, keyType);

    private protected Task<ConnectionPair> ConnectAsync(
        DatagramPair path,
        DtlsProtocols version,
        Action<DtlsConnectionOptions>? both = null,
        Action<DtlsClientConnectionOptions>? client = null,
        Action<DtlsServerConnectionOptions>? server = null,
        DtlsKeyType keyType = DtlsKeyType.EcdsaP256
    ) => ConnectAsync(path.Client, path.Server, version, both, client, server, keyType);

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The pair owns the certificates; without one they are disposed here."
    )]
    private protected async Task<ConnectionPair> ConnectAsync(
        IDatagramTransport clientSide,
        IDatagramTransport serverSide,
        DtlsProtocols version,
        Action<DtlsConnectionOptions>? both = null,
        Action<DtlsClientConnectionOptions>? client = null,
        Action<DtlsServerConnectionOptions>? server = null,
        DtlsKeyType keyType = DtlsKeyType.EcdsaP256
    )
    {
        CertificatePair certificates = new(keyType);
        (Task<DtlsConnection> connecting, Task<DtlsConnection> accepting) = await HandshakeAsync(
            clientSide,
            serverSide,
            certificates,
            options =>
            {
                options.EnabledProtocols = version;
                both?.Invoke(options);
            },
            client,
            server
        );
        try
        {
            return new ConnectionPair(await connecting, await accepting, certificates);
        }
        catch
        {
            foreach (Task<DtlsConnection> side in new[] { connecting, accepting })
            {
                if (side.IsCompletedSuccessfully)
                {
                    await (await side).DisposeAsync();
                }
            }

            certificates.Dispose();
            throw;
        }
    }

    // A handshake that both sides give up: the error each of them reports.
    private protected async Task<(DtlsException Client, DtlsException Server)> FailAsync(
        DatagramPair path,
        Action<DtlsConnectionOptions>? both = null,
        Action<DtlsClientConnectionOptions>? client = null,
        Action<DtlsServerConnectionOptions>? server = null
    )
    {
        using CertificatePair certificates = new();
        (Task<DtlsConnection> connecting, Task<DtlsConnection> accepting) = await HandshakeAsync(
            path.Client,
            path.Server,
            certificates,
            both,
            client,
            server
        );
        return (await ErrorAsync(connecting), await ErrorAsync(accepting));

        static async Task<DtlsException> ErrorAsync(Task handshake)
        {
            AuthenticationException error =
                await Assert.ThrowsExactlyAsync<AuthenticationException>(() => handshake);
            return Assert.IsInstanceOfType<DtlsException>(error.InnerException);
        }
    }

    private protected async Task<byte[]> ReceiveAsync(DtlsConnection connection)
    {
        byte[] buffer = new byte[4096];
        int length = await connection.ReceiveAsync(buffer, Token);
        return buffer[..length];
    }

    // The largest message one send takes arrives as it was sent.
    private protected async Task CarriesAsync(DtlsConnection from, DtlsConnection to)
    {
        byte[] message = new byte[from.MaximumApplicationDataSize];
        Random.Shared.NextBytes(message);
        await from.SendAsync(message, Token);
        Assert.AreSequenceEqual(message, await ReceiveAsync(to));
    }

    private protected async Task TalkAsync(ConnectionPair pair)
    {
        await CarriesAsync(pair.Client, pair.Server);
        await CarriesAsync(pair.Server, pair.Client);
    }

    // Runs both sides until each has connected or failed.
    private async Task<(Task<DtlsConnection> Client, Task<DtlsConnection> Server)> HandshakeAsync(
        IDatagramTransport clientSide,
        IDatagramTransport serverSide,
        CertificatePair certificates,
        Action<DtlsConnectionOptions>? both,
        Action<DtlsClientConnectionOptions>? client,
        Action<DtlsServerConnectionOptions>? server
    )
    {
        DtlsClientConnectionOptions clientOptions = certificates.ClientOptions();
        DtlsServerConnectionOptions serverOptions = certificates.ServerOptions();
        clientOptions.LoggerFactory = Log;
        serverOptions.LoggerFactory = Log;
        both?.Invoke(clientOptions);
        both?.Invoke(serverOptions);
        client?.Invoke(clientOptions);
        server?.Invoke(serverOptions);
        Task<DtlsConnection> accepting = DtlsConnection
            .AcceptAsync(serverSide, serverOptions, Token)
            .AsTask();
        Task<DtlsConnection> connecting = DtlsConnection
            .ConnectAsync(clientSide, clientOptions, Token)
            .AsTask();
        await Task.WhenAll((Task)connecting, accepting)
            .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        return (connecting, accepting);
    }
}
