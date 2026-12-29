using System.Buffers.Binary;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using static Dtls.Core.Tests.SchannelNative;

namespace Dtls.Core.Tests;

// Windows' own DTLS 1.2, Schannel, driven through SSPI as a peer for the interop tests. It runs the
// handshake over an IDatagramTransport, asks for DTLS-SRTP and the SRTP keying material exporter, and
// protects application data with EncryptMessage and DecryptMessage.
[SupportedOSPlatform("windows")]
internal sealed class SchannelPeer : IDisposable
{
    public const string ExporterLabel = "EXTRACTOR-dtls_srtp";
    public const int KeyingMaterialLength = 60;

    // A DTLS server binds its cookie to the client's address, which SSPI takes as a SOCKADDR in a
    // SECBUFFER_EXTRA input buffer. The in-memory path has no address, so a fixed one stands in.
    private static readonly byte[] _clientAddress =
    [
        2,
        0,
        0x30,
        0x39,
        127,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];

    private static readonly byte[] _srtpProfiles = SrtpProfiles(
        SrtpProtectionProfile.AeadAes128Gcm,
        SrtpProtectionProfile.Aes128CmHmacSha180
    );

    private readonly IDatagramTransport _transport;
    private readonly X509Certificate2 _certificate;
    private readonly bool _server;
    private SecHandle _credential;
    private SecHandle _context;
    private bool _hasContext;
    private bool _keyingMaterialRequested;

    private SchannelPeer(IDatagramTransport transport, X509Certificate2 certificate, bool server)
    {
        _transport = transport;
        _certificate = certificate;
        _server = server;
    }

    public SrtpProtectionProfile SrtpProfile { get; private set; }

    public int CipherSuite { get; private set; }

    public byte[] KeyingMaterial { get; private set; } = [];

    public byte[] RemoteCertificate { get; private set; } = [];

    // Runs the handshake as a client or as a server, and logs every step.
    public static async Task<SchannelPeer> HandshakeAsync(
        IDatagramTransport transport,
        X509Certificate2 certificate,
        bool server,
        TestLog log,
        CancellationToken cancellationToken
    )
    {
        SchannelPeer peer = new(transport, certificate, server);
        try
        {
            peer.AcquireCredentials();
            byte[] buffer = new byte[65535];

            // A server starts from the client's first datagram.
            byte[]? input = server
                ? buffer[..await transport.ReceiveAsync(buffer, cancellationToken)]
                : null;
            while (true)
            {
                (int status, List<byte[]> output) = peer.Step(input);
                log.AppendLine(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Schannel: {input?.Length ?? 0} bytes in, 0x{status:X8}, out [{string.Join(", ", output.Select(static o => o.Length))}]"
                    )
                );
                foreach (byte[] datagram in output)
                {
                    await transport.SendAsync(datagram, cancellationToken);
                }

                if (status == SecEOk)
                {
                    peer.ReadResults();
                    return peer;
                }

                if (status != SecIContinueNeeded)
                {
                    throw new Win32Exception(
                        status,
                        $"Schannel's handshake failed with 0x{status:X8}."
                    );
                }

                input = buffer[..await transport.ReceiveAsync(buffer, cancellationToken)];
            }
        }
        catch
        {
            peer.Dispose();
            throw;
        }
    }

    public async Task SendAsync(byte[] data, CancellationToken cancellationToken)
    {
        byte[] datagram = Encrypt(data);
        await _transport.SendAsync(datagram, cancellationToken);
    }

    public async Task<byte[]> ReceiveAsync(CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[65535];
        while (true)
        {
            int length = await _transport.ReceiveAsync(buffer, cancellationToken);
            byte[]? data = Decrypt(buffer.AsSpan(0, length));
            if (data is not null)
            {
                return data;
            }
        }
    }

    public void Dispose()
    {
        if (_hasContext)
        {
            _ = DeleteSecurityContext(ref _context);
        }

        _ = FreeCredentialsHandle(ref _credential);
    }

    // SEC_SRTP_PROTECTION_PROFILES: the list's size in bytes, then the profiles in network byte order.
    private static byte[] SrtpProfiles(params ReadOnlySpan<SrtpProtectionProfile> profiles)
    {
        byte[] buffer = new byte[2 + (2 * profiles.Length)];
        BinaryPrimitives.WriteUInt16LittleEndian(buffer, (ushort)(2 * profiles.Length));
        for (int i = 0; i < profiles.Length; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(2 + (2 * i)), (ushort)profiles[i]);
        }

        return buffer;
    }

    // Keeps what Schannel allocated for this side to send, and gives the memory back.
    private static void Collect(SecBuffer made, List<byte[]>? output)
    {
        unsafe
        {
            if (made.Buffer is null)
            {
                return;
            }

            if (made.Size > 0)
            {
                output?.Add(new ReadOnlySpan<byte>(made.Buffer, (int)made.Size).ToArray());
            }

            _ = FreeContextBuffer(made.Buffer);
        }
    }

    private void AcquireCredentials()
    {
        unsafe
        {
            var certificate = (CertContext*)_certificate.Handle;
            SchannelCred credential = new()
            {
                Version = SchannelCredVersion,
                CredentialCount = 1,
                Credentials = (nint)(&certificate),
                EnabledProtocols = _server ? SpProtDtls12Server : SpProtDtls12Client,
                Flags = _server ? 0 : SchCredManualCredValidation | SchCredNoDefaultCreds,
            };
            long expiry;
            int status = AcquireCredentialsHandleW(
                principal: null,
                "Microsoft Unified Security Protocol Provider",
                _server ? SecpkgCredInbound : SecpkgCredOutbound,
                0,
                &credential,
                0,
                0,
                out _credential,
                &expiry
            );
            GC.KeepAlive(_certificate);
            if (status != SecEOk)
            {
                throw new Win32Exception(
                    status,
                    $"AcquireCredentialsHandle failed with 0x{status:X8}."
                );
            }
        }
    }

    // Hands a received datagram (none for a client's first step) to the handshake; returns the status and the
    // datagrams to send. Several messages in one datagram and SEC_I_MESSAGE_FRAGMENT take further calls.
    private (int Status, List<byte[]> Output) Step(byte[]? input)
    {
        List<byte[]> output = [];
        while (true)
        {
            (int status, int unread) = Negotiate(input, output);
            if (unread > 0)
            {
                input = input?[^unread..];
            }
            else if (status == SecIMessageFragment)
            {
                input = null;
            }
            else
            {
                return (status, output);
            }
        }
    }

    // One call into the handshake; also returns how many bytes of the input it left.
    private (int Status, int Unread) Negotiate(byte[]? input, List<byte[]> output)
    {
        unsafe
        {
            fixed (byte* inputBytes = input)
            fixed (byte* profiles = _srtpProfiles)
            fixed (byte* address = _clientAddress)
            {
                SecBuffer* given = stackalloc SecBuffer[4];
                int count = 0;
                if (input is not null)
                {
                    given[count++] = new SecBuffer(SecbufferToken, input.Length, inputBytes);
                    given[count++] = new SecBuffer(SecbufferEmpty, 0, buffer: null);
                }

                if (_server)
                {
                    given[count++] = new SecBuffer(SecbufferExtra, _clientAddress.Length, address);
                }

                // A client names its profiles once; a server on every call until the handshake is done, because
                // after a HelloVerifyRequest the context that answers is new.
                if (_server ? input is not null : !_hasContext)
                {
                    given[count++] = new SecBuffer(
                        SecbufferSrtpProtectionProfiles,
                        _srtpProfiles.Length,
                        profiles
                    );
                }

                SecBufferDesc inDesc = new(given, count);
                SecBuffer* made = stackalloc SecBuffer[2];
                made[0] = new SecBuffer(SecbufferToken, 0, buffer: null);
                made[1] = new SecBuffer(SecbufferAlert, 0, buffer: null);
                SecBufferDesc outDesc = new(made, 2);
                int status = _server
                    ? Accept(&inDesc, &outDesc)
                    : Initialize(count > 0 ? &inDesc : null, &outDesc);

                // A server answering with a HelloVerifyRequest keeps no context yet: it exists once the handle does.
                _hasContext = _context.Lower != 0 || _context.Upper != 0;
                if (_hasContext && !_keyingMaterialRequested)
                {
                    RequestKeyingMaterial();
                }

                Collect(made[0], output);
                Collect(made[1], output: null);
                bool left = input is not null && given[1].Type == SecbufferExtra;
                return (status, left ? (int)given[1].Size : 0);
            }
        }
    }

    private int Accept(SecBufferDesc* input, SecBufferDesc* output)
    {
        unsafe
        {
            SecHandle context = _context;
            uint attributes;
            long expiry;
            return AcceptSecurityContext(
                ref _credential,
                _hasContext ? &context : null,
                input,
                AscReqDatagram
                    | AscReqConfidentiality
                    | AscReqAllocateMemory
                    | AscReqExtendedError
                    | AscReqMutualAuth,
                0,
                ref _context,
                output,
                &attributes,
                &expiry
            );
        }
    }

    private int Initialize(SecBufferDesc* input, SecBufferDesc* output)
    {
        unsafe
        {
            SecHandle context = _context;
            uint attributes;
            long expiry;
            return InitializeSecurityContextW(
                ref _credential,
                _hasContext ? &context : null,
                targetName: null,
                IscReqDatagram
                    | IscReqConfidentiality
                    | IscReqAllocateMemory
                    | IscReqExtendedError
                    | IscReqManualCredValidation
                    | IscReqUseSuppliedCreds,
                0,
                0,
                input,
                0,
                ref _context,
                output,
                &attributes,
                &expiry
            );
        }
    }

    // The exporter has to be asked for before the handshake completes (SECPKG_ATTR_KEYING_MATERIAL_INFO).
    private void RequestKeyingMaterial()
    {
        unsafe
        {
            byte[] label = Encoding.ASCII.GetBytes(ExporterLabel + "\0");
            fixed (byte* labelBytes = label)
            {
                KeyingMaterialInfo info = new()
                {
                    LabelSize = (ushort)label.Length,
                    Label = labelBytes,
                    KeyingMaterialSize = KeyingMaterialLength,
                };
                int status = SetContextAttributesW(
                    ref _context,
                    SecpkgAttrKeyingMaterialInfo,
                    &info,
                    (uint)sizeof(KeyingMaterialInfo)
                );
                // Until the cookie exchange is over a server's context cannot take it yet; the next step asks again.
                _keyingMaterialRequested = status == SecEOk;
                if (status is not (SecEOk or SecEInvalidHandle))
                {
                    throw new Win32Exception(
                        status,
                        $"Setting the keying material exporter failed with 0x{status:X8}."
                    );
                }
            }
        }
    }

    private void ReadResults()
    {
        unsafe
        {
            KeyingMaterialResult material;
            int status = QueryContextAttributesW(ref _context, SecpkgAttrKeyingMaterial, &material);
            if (status == SecEOk)
            {
                KeyingMaterial = new ReadOnlySpan<byte>(
                    material.Material,
                    (int)material.Size
                ).ToArray();
                _ = FreeContextBuffer(material.Material);
            }

            SrtpParameters srtp;
            if (QueryContextAttributesW(ref _context, SecpkgAttrSrtpParameters, &srtp) == SecEOk)
            {
                // SSPI carries SRTP profiles in network byte order, as they are on the wire.
                SrtpProfile = (SrtpProtectionProfile)
                    BinaryPrimitives.ReverseEndianness(srtp.ProtectionProfile);
                if (srtp.MasterKeyIdentifier is not null)
                {
                    _ = FreeContextBuffer(srtp.MasterKeyIdentifier);
                }
            }

            CipherInfo cipher = new() { Version = 1 };
            if (QueryContextAttributesW(ref _context, SecpkgAttrCipherInfo, &cipher) == SecEOk)
            {
                CipherSuite = (int)cipher.CipherSuite;
            }

            void* remote;
            if (
                QueryContextAttributesW(ref _context, SecpkgAttrRemoteCertContext, &remote)
                    == SecEOk
                && remote is not null
            )
            {
                using X509Certificate2 certificate = new((nint)remote);
                RemoteCertificate = certificate.RawData;
                _ = CertFreeCertificateContext(remote);
            }
        }
    }

    private byte[] Encrypt(byte[] data)
    {
        unsafe
        {
            StreamSizes sizes;
            int status = QueryContextAttributesW(ref _context, SecpkgAttrStreamSizes, &sizes);
            if (status != SecEOk)
            {
                throw new Win32Exception(
                    status,
                    $"Querying the stream sizes failed with 0x{status:X8}."
                );
            }

            byte[] message = new byte[sizes.Header + data.Length + sizes.Trailer];
            data.CopyTo(message, (int)sizes.Header);
            fixed (byte* bytes = message)
            {
                SecBuffer* buffers = stackalloc SecBuffer[4];
                buffers[0] = new SecBuffer(SecbufferStreamHeader, (int)sizes.Header, bytes);
                buffers[1] = new SecBuffer(SecbufferData, data.Length, bytes + sizes.Header);
                buffers[2] = new SecBuffer(
                    SecbufferStreamTrailer,
                    (int)sizes.Trailer,
                    bytes + sizes.Header + data.Length
                );
                buffers[3] = new SecBuffer(SecbufferEmpty, 0, buffer: null);
                SecBufferDesc desc = new(buffers, 4);
                status = EncryptMessage(ref _context, 0, &desc, 0);
                if (status != SecEOk)
                {
                    throw new Win32Exception(status, $"EncryptMessage failed with 0x{status:X8}.");
                }

                return message[..(int)(buffers[0].Size + buffers[1].Size + buffers[2].Size)];
            }
        }
    }

    // The plaintext of a datagram, or null when it held no application data.
    private byte[]? Decrypt(Span<byte> datagram)
    {
        unsafe
        {
            fixed (byte* bytes = datagram)
            {
                SecBuffer* buffers = stackalloc SecBuffer[4];
                buffers[0] = new SecBuffer(SecbufferData, datagram.Length, bytes);
                buffers[1] = new SecBuffer(SecbufferEmpty, 0, buffer: null);
                buffers[2] = new SecBuffer(SecbufferEmpty, 0, buffer: null);
                buffers[3] = new SecBuffer(SecbufferEmpty, 0, buffer: null);
                SecBufferDesc desc = new(buffers, 4);
                int status = DecryptMessage(ref _context, &desc, 0, qualityOfProtection: null);
                if (status != SecEOk)
                {
                    throw new Win32Exception(status, $"DecryptMessage failed with 0x{status:X8}.");
                }

                for (int i = 0; i < 4; i++)
                {
                    if (buffers[i].Type == SecbufferData)
                    {
                        return new ReadOnlySpan<byte>(
                            buffers[i].Buffer,
                            (int)buffers[i].Size
                        ).ToArray();
                    }
                }

                return null;
            }
        }
    }
}
