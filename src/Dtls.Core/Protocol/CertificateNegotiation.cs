using System.Collections.Immutable;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// Whether each side authenticates with an X.509 certificate or a raw public key (RFC 7250 section 4). Without the
// extensions it is a certificate.
internal sealed class CertificateNegotiation(HandshakeContext context)
{
    private readonly ProtocolSettings _settings = context.Settings;

    // Server: the extensions the client's hello had, which are answered.
    private bool _answersLocal;
    private bool _answersRemote;

    // What this side authenticates with; null when it has nothing the peer takes.
    public LocalCredential? Local { get; private set; }

    public CertificateType RemoteType { get; private set; }

    private ImmutableArray<CertificateType> Provided =>
        [.. _settings.Credentials.Select(static credential => credential.Type)];

    // Client: the types it can provide and those it accepts, each left out when it is only the default.
    public void Offer(Extensions extensions)
    {
        if (WasOffered(ExtensionType.ClientCertificateType))
        {
            _ = extensions.Add(
                ExtensionType.ClientCertificateType,
                HelloExtensions.CertificateTypes(Provided)
            );
        }

        if (WasOffered(ExtensionType.ServerCertificateType))
        {
            _ = extensions.Add(
                ExtensionType.ServerCertificateType,
                HelloExtensions.CertificateTypes(_settings.AcceptedCertificateTypes)
            );
        }
    }

    public bool WasOffered(ushort type) =>
        type switch
        {
            ExtensionType.ClientCertificateType => Provided.Contains(CertificateType.RawPublicKey),
            ExtensionType.ServerCertificateType => _settings.AcceptedCertificateTypes.Contains(
                CertificateType.RawPublicKey
            ),
            _ => false,
        };

    // Client: the types the server chose.
    public void AcceptAnswer(Extensions extensions)
    {
        CertificateType local = Chosen(extensions, ExtensionType.ClientCertificateType, Provided);
        Local = _settings.Credentials.FirstOrDefault(credential => credential.Type == local);
        RemoteType = Chosen(
            extensions,
            ExtensionType.ServerCertificateType,
            _settings.AcceptedCertificateTypes
        );
    }

    // Server: what it authenticates with, by the client's preference; null when it has nothing the client takes.
    public LocalCredential? SelectLocal(Extensions extensions)
    {
        (List<CertificateType> types, _answersLocal) = Offered(
            extensions,
            ExtensionType.ServerCertificateType
        );
        Local = types
            .Select(type => _settings.Credentials.FirstOrDefault(c => c.Type == type))
            .FirstOrDefault(static credential => credential is not null);
        return Local;
    }

    // Server: what it asks the client for.
    public void SelectRemote(Extensions extensions)
    {
        (List<CertificateType> types, _answersRemote) = Offered(
            extensions,
            ExtensionType.ClientCertificateType
        );
        RemoteType = _settings.AcceptedCertificateTypes.Any(types.Contains)
            ? _settings.AcceptedCertificateTypes.First(types.Contains)
            : throw DtlsException.UnsupportedCertificate(
                "the client has no certificate type this server accepts"
            );
    }

    // Server: the types chosen, for what the client named. client_certificate_type goes only with a CertificateRequest.
    public void Answer(Extensions extensions)
    {
        if (_answersRemote)
        {
            _ = extensions.Add(
                ExtensionType.ClientCertificateType,
                HelloExtensions.CertificateType(RemoteType)
            );
        }

        if (_answersLocal && Local is not null)
        {
            _ = extensions.Add(
                ExtensionType.ServerCertificateType,
                HelloExtensions.CertificateType(Local.Type)
            );
        }
    }

    private static CertificateType Chosen(
        Extensions extensions,
        ushort extension,
        ImmutableArray<CertificateType> offered
    )
    {
        if (!extensions.TryGet(extension, out ReadOnlySpan<byte> data))
        {
            return CertificateType.X509;
        }

        CertificateType type = HelloExtensions.ReadCertificateType(data);
        return offered.Contains(type)
            ? type
            : throw DtlsException.IllegalParameter(
                "the server chose a certificate type that was not offered"
            );
    }

    private static (List<CertificateType> Types, bool Named) Offered(
        Extensions extensions,
        ushort extension
    ) =>
        extensions.TryGet(extension, out ReadOnlySpan<byte> data)
            ? (HelloExtensions.ReadCertificateTypes(data), true)
            : ([CertificateType.X509], false);
}
