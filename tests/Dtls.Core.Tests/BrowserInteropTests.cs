using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Dtls.Core.Tests;

// DTLS-SRTP with the browsers, as WebRTC uses it (RFC 8827): the certificates' fingerprints travel in the session
// description, and the browser protects a tone with the keys it exported. One browser at a time: each is a dozen
// processes, and several at once next to the other tests froze small machines.
[TestClass]
[DoNotParallelize]
public sealed partial class BrowserInteropTests(TestContext testContext) : InteropTest(testContext)
{
    private const string Page = """
        <!doctype html><title>Dtls.Core</title><script>
        const post = async text => (await fetch('/', { method: 'POST', body: text })).text();
        (async () => {
          const audio = new AudioContext();
          const tone = audio.createOscillator();
          const out = audio.createMediaStreamDestination();
          tone.connect(out);
          tone.start();
          const pc = new RTCPeerConnection();
          pc.addTrack(out.stream.getAudioTracks()[0], out.stream);
          await pc.setLocalDescription(await pc.createOffer());
          const done = new Promise(resolve => pc.onconnectionstatechange = () => {
            if (['connected', 'failed'].includes(pc.connectionState)) resolve(pc.connectionState);
          });
          await pc.setRemoteDescription({ type: 'answer', sdp: await post(pc.localDescription.sdp) });
          await post(await done);
        })().catch(error => post('error: ' + error));
        </script>
        """;

    [GeneratedRegex(
        @"^a=fingerprint:(?<value>.+?)\r?$",
        RegexOptions.Multiline | RegexOptions.NonBacktracking
    )]
    private static partial Regex OfferedFingerprint { get; }

    [GeneratedRegex(
        @"^m=audio \d+ \S+ (?<value>\d+)",
        RegexOptions.Multiline | RegexOptions.NonBacktracking
    )]
    private static partial Regex OfferedFormat { get; }

    [TestMethod]
    [DataRow("Chrome", DtlsProtocols.Dtls13, true)]
    [DataRow("Chrome", DtlsProtocols.Dtls13, false)]
    [DataRow("Chrome", DtlsProtocols.Dtls12, true)]
    [DataRow("Chrome", DtlsProtocols.Dtls12, false)]
    [DataRow("Firefox", DtlsProtocols.Dtls13, true)]
    [DataRow("Firefox", DtlsProtocols.Dtls13, false)]
    [DataRow("Firefox", DtlsProtocols.Dtls12, true)]
    [DataRow("Firefox", DtlsProtocols.Dtls12, false)]
    [DataRow("Edge", DtlsProtocols.Dtls13, true)]
    [DataRow("Edge", DtlsProtocols.Dtls13, false)]
    public async Task Handshake_WithBrowser_SharesTheSrtpKeys(
        string name,
        DtlsProtocols version,
        bool browserIsClient
    )
    {
        using CertificatePair certificates = new();
        await using Browser browser = await Browser.StartAsync(Log, name, Page, Token);
        await using IceLitePath path = new(OwnAddress());

        BrowserPost offer = await browser.ReceiveAsync(Token);
        Log.AppendLine(offer.Text);
        var peer = DtlsFingerprint.Parse(
            OfferedFingerprint.Match(offer.Text).Groups["value"].Value
        );
        offer.Answer(
            Answer(offer.Text, path, DtlsFingerprint.Compute(certificates.Server), browserIsClient)
        );
        await path.Nominated.WaitAsync(Token);
        await using DtlsConnection connection = await HandshakeAsync(
            path,
            certificates,
            peer,
            version,
            browserIsClient
        );
        BrowserPost state = await browser.ReceiveAsync(Token);
        state.Answer("");

        Assert.AreEqual("connected", state.Text);
        Assert.AreEqual(version, connection.NegotiatedProtocol);
        Assert.IsNotNull(connection.SrtpKeyingMaterial);
        SrtpKeyingMaterial keys = connection.SrtpKeyingMaterial;
        byte[] packet = await path.ReceiveRtpAsync(Token);
        Assert.IsTrue(
            browserIsClient
                ? SrtpPacket.IsAuthentic(packet, keys.ClientMasterKey, keys.ClientMasterSalt)
                : SrtpPacket.IsAuthentic(packet, keys.ServerMasterKey, keys.ServerMasterSalt)
        );
    }

    // The answer to an offer of one audio track, with the first of its codecs.
    private static string Answer(
        string offer,
        IceLitePath path,
        DtlsFingerprint fingerprint,
        bool browserIsClient
    )
    {
        string format = OfferedFormat.Match(offer).Groups["value"].Value;
        string address = path.LocalEndPoint.Address.ToString();
        string port = path.LocalEndPoint.Port.ToString(CultureInfo.InvariantCulture);
        string[] lines =
        [
            "v=0",
            "o=- 1 1 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=ice-lite",
            "a=group:BUNDLE 0",
            $"m=audio {port} UDP/TLS/RTP/SAVPF {format}",
            $"c=IN IP4 {address}",
            "a=mid:0",
            $"a=ice-ufrag:{path.Fragment}",
            $"a=ice-pwd:{path.Password}",
            $"a=fingerprint:{fingerprint}",
            $"a=setup:{(browserIsClient ? "passive" : "active")}",
            "a=recvonly",
            "a=rtcp-mux",
            $"a=rtpmap:{format} opus/48000/2",
            $"a=candidate:1 1 udp 2130706431 {address} {port} typ host",
            "a=end-of-candidates",
            "",
        ];
        Assert.Contains($"a=rtpmap:{format} opus/48000/2", offer);
        return string.Join("\r\n", lines);
    }

    // Browsers offer the addresses of the network, never the loopback one.
    private static IPAddress OwnAddress()
    {
        IPAddress? address = NetworkInterface
            .GetAllNetworkInterfaces()
            .Where(static i => i.OperationalStatus == OperationalStatus.Up)
            .Select(static i => i.GetIPProperties())
            .Where(static p =>
                p.GatewayAddresses.Any(static g =>
                    g.Address.AddressFamily == AddressFamily.InterNetwork
                    && !g.Address.Equals(IPAddress.Any)
                )
            )
            .SelectMany(static p => p.UnicastAddresses)
            .Select(static a => a.Address)
            .FirstOrDefault(static a => a.AddressFamily == AddressFamily.InterNetwork);
        if (address is null)
        {
            Assert.Inconclusive("This machine is on no IPv4 network.");
        }

        return address;
    }

    private async Task<DtlsConnection> HandshakeAsync(
        IceLitePath path,
        CertificatePair certificates,
        DtlsFingerprint peer,
        DtlsProtocols version,
        bool browserIsClient
    )
    {
        if (browserIsClient)
        {
            DtlsServerConnectionOptions server = certificates.ServerOptions();
            server.ServerAuthenticationOptions.RemoteCertificateValidationCallback =
                peer.CreateValidationCallback();
            server.EnabledProtocols = version;
            server.SrtpProtectionProfiles = [SrtpProtectionProfile.Aes128CmHmacSha180];
            server.LoggerFactory = Log;
            return await DtlsConnection.AcceptAsync(path, server, Token);
        }

        DtlsClientConnectionOptions client = certificates.ClientOptions();
        client.ClientAuthenticationOptions.ClientCertificates = [certificates.Server];
        client.ClientAuthenticationOptions.RemoteCertificateValidationCallback =
            peer.CreateValidationCallback();
        client.EnabledProtocols = version;
        client.SrtpProtectionProfiles = [SrtpProtectionProfile.Aes128CmHmacSha180];
        return await ConnectAsync(path, client);
    }
}
