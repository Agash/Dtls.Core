using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Tests;

[TestClass]
public sealed class DependencyInjectionTests(TestContext testContext) : ConnectionTest(testContext)
{
    [TestMethod]
    public async Task AddDtls_NamedOptions_ConnectWithTheApplicationsLogger()
    {
        using CertificatePair certificates = new();
        ServiceCollection services = new();
        _ = services
            .AddSingleton<ILoggerFactory>(Log)
            .AddDtlsClient("webrtc", options =>
                options.ClientAuthenticationOptions = certificates
                    .ClientOptions()
                    .ClientAuthenticationOptions
            )
            .AddDtlsServer("webrtc", options =>
                options.ServerAuthenticationOptions = certificates
                    .ServerOptions()
                    .ServerAuthenticationOptions
            );
        await using ServiceProvider provider = services.BuildServiceProvider();
        DtlsConnectionFactory factory = provider.GetRequiredService<DtlsConnectionFactory>();
        DatagramPair path = new();

        Task<DtlsConnection> accepting = factory.AcceptAsync(path.Server, "webrtc", Token).AsTask();
        await using DtlsConnection client = await factory.ConnectAsync(
            path.Client,
            "webrtc",
            Token
        );
        await using DtlsConnection server = await accepting;

        Assert.AreEqual(client.NegotiatedCipherSuite, server.NegotiatedCipherSuite);
        Assert.Contains("DTLS connected", Log.ToString());
    }

    [TestMethod]
    public async Task Listen_NamedOptions_AcceptsWithTheApplicationsLogger()
    {
        using CertificatePair certificates = new();
        ServiceCollection services = new();
        _ = services
            .AddSingleton<ILoggerFactory>(Log)
            .AddDtlsServer("devices", options =>
                options.ServerAuthenticationOptions = certificates
                    .ServerOptions()
                    .ServerAuthenticationOptions
            );
        await using ServiceProvider provider = services.BuildServiceProvider();
        await using DtlsListener listener = provider
            .GetRequiredService<DtlsConnectionFactory>()
            .Listen(Loopback.At(0), "devices");

        DtlsClientConnectionOptions options = certificates.ClientOptions();
        options.SrtpProtectionProfiles = [];
        using var transport = UdpDatagramTransport.Connect(listener.LocalEndPoint);
        await using DtlsConnection client = await DtlsConnection.ConnectAsync(
            transport,
            options,
            Token
        );
        await using DtlsConnection server = await listener.AcceptConnectionAsync(Token);

        await CarriesAsync(client, server);
        Assert.Contains("DTLS connected", Log.ToString());
    }

    [TestMethod]
    public void AddDtls_Twice_RegistersOneFactory()
    {
        ServiceCollection services = new();
        _ = services.AddDtls().AddDtls();

        _ = Assert.ContainsSingle(
            static d => d.ServiceType == typeof(DtlsConnectionFactory),
            services
        );
    }
}
