using System.Text;

namespace Dtls.Core.Tests;

// A handshake with another implementation. Both sides authenticate each other and export the DTLS-SRTP keying material,
// which has to be the same.
public abstract class InteropTest(TestContext testContext) : ConnectionTest(testContext)
{
    private protected const string ExporterLabel = "EXTRACTOR-dtls_srtp";

    private protected static byte[] Export(DtlsConnection connection, int length)
    {
        byte[] material = new byte[length];
        connection.ExportKeyingMaterial(ExporterLabel, material);
        return material;
    }

    private protected async Task<DtlsConnection> ConnectAsync(
        IDatagramTransport transport,
        DtlsClientConnectionOptions options
    )
    {
        options.LoggerFactory = Log;
        return await DtlsConnection.ConnectAsync(transport, options, Token);
    }

    // A listener on a port of its own on this machine.
    private protected DtlsListener Listen(DtlsServerConnectionOptions options, int port = 0)
    {
        options.LoggerFactory = Log;
        return DtlsListener.Listen(
            new DtlsListenerOptions
            {
                ListenEndPoint = Loopback.At(port),
                ConnectionOptions = options,
            }
        );
    }

    private protected ValueTask SendTextAsync(DtlsConnection connection, string text) =>
        connection.SendAsync(Encoding.ASCII.GetBytes(text), Token);

    private protected async Task<string> ReceiveTextAsync(DtlsConnection connection) =>
        Encoding.ASCII.GetString(await ReceiveAsync(connection));
}
