using System.Net.Security;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// The extensions both versions negotiate the same way: connection IDs and the return routability check, which a
// ServerHello answers, and the record size limit, DTLS-SRTP and ALPN, which DTLS 1.3 answers in EncryptedExtensions.
internal sealed class ExtensionNegotiation(HandshakeContext context)
{
    private readonly ProtocolSettings _settings = context.Settings;
    private bool _peerStatedRecordSizeLimit;
    private bool _peerOfferedReturnRoutabilityCheck;

    // The return routability check goes with connection IDs, when this side validates new addresses by it
    // (draft-ietf-tls-dtls-rrc section 3).
    private bool UsesReturnRoutabilityCheck =>
        _settings.ConnectionIdLength is not null
        && _settings.PeerAddressValidation == DtlsPeerAddressValidation.ReturnRoutabilityCheck;

    // Client: what the ClientHello offers.
    public void Offer(Extensions extensions)
    {
        if (!_settings.SrtpProfiles.IsEmpty)
        {
            _ = extensions.Add(
                ExtensionType.UseSrtp,
                HelloExtensions.UseSrtp(_settings.SrtpProfiles)
            );
        }

        if (context.ConnectionIds.Offered is { } connectionId)
        {
            _ = extensions.Add(
                ExtensionType.ConnectionId,
                HelloExtensions.ConnectionId(connectionId)
            );
        }

        if (UsesReturnRoutabilityCheck)
        {
            _ = extensions.Add(ExtensionType.ReturnRoutabilityCheck, []);
        }

        // RFC 8449 section 4: advertised even without a need to limit, which lets the server advertise its own.
        _ = extensions.Add(
            ExtensionType.RecordSizeLimit,
            HelloExtensions.RecordSizeLimit(_settings.RecordSizeLimit)
        );
        if (!_settings.ApplicationProtocols.IsEmpty)
        {
            _ = extensions.Add(
                ExtensionType.ApplicationLayerProtocolNegotiation,
                HelloExtensions.ApplicationProtocols(_settings.ApplicationProtocols)
            );
        }
    }

    // Client: whether this ClientHello offered an extension Offer decides about; a server may answer no other.
    public bool WasOffered(ushort type) =>
        type switch
        {
            ExtensionType.UseSrtp => !_settings.SrtpProfiles.IsEmpty,
            ExtensionType.ConnectionId => context.ConnectionIds.Offered is not null,
            ExtensionType.ReturnRoutabilityCheck => UsesReturnRoutabilityCheck,
            ExtensionType.RecordSizeLimit => true,
            ExtensionType.ApplicationLayerProtocolNegotiation => !_settings
                .ApplicationProtocols
                .IsEmpty,
            _ => false,
        };

    // Either side: connection IDs are agreed when both sent the extension, and the return routability check when both
    // sent that and connection IDs are.
    public void AcceptConnectionIds(Extensions extensions)
    {
        if (
            context.ConnectionIds.Offered is not null
            && extensions.TryGet(ExtensionType.ConnectionId, out ReadOnlySpan<byte> connectionId)
        )
        {
            context.ConnectionIds.Agree(HelloExtensions.ReadConnectionId(connectionId));
        }

        _peerOfferedReturnRoutabilityCheck = extensions.TryGet(
            ExtensionType.ReturnRoutabilityCheck,
            out ReadOnlySpan<byte> check
        );
        if (!check.IsEmpty)
        {
            throw DtlsException.Decode("the rrc extension, which is empty");
        }

        context.ConnectionIds.ChecksReturnRoutability =
            _peerOfferedReturnRoutabilityCheck
            && UsesReturnRoutabilityCheck
            && context.ConnectionIds.AreAgreed;
    }

    // Client: the server's record size limit, DTLS-SRTP profile and application protocol. Asking for DTLS-SRTP
    // requires it.
    public void AcceptAnswer(Extensions extensions)
    {
        AcceptRecordSizeLimit(extensions);
        if (!_settings.SrtpProfiles.IsEmpty)
        {
            if (!extensions.TryGet(ExtensionType.UseSrtp, out ReadOnlySpan<byte> srtp))
            {
                throw DtlsException.HandshakeFailure("the server does not use DTLS-SRTP");
            }

            context.Negotiated.SrtpProfile =
                HelloExtensions.ReadUseSrtp(srtp) is [var profile]
                && _settings.SrtpProfiles.Contains(profile)
                    ? profile
                    : throw DtlsException.IllegalParameter(
                        "the server chose an SRTP protection profile that was not offered"
                    );
        }

        if (
            extensions.TryGet(
                ExtensionType.ApplicationLayerProtocolNegotiation,
                out ReadOnlySpan<byte> alpn
            )
        )
        {
            context.Negotiated.ApplicationProtocol =
                HelloExtensions.ReadApplicationProtocols(alpn) is [var protocol]
                && _settings.ApplicationProtocols.Contains(protocol)
                    ? protocol
                    : throw DtlsException.IllegalParameter(
                        "the server chose an application protocol that was not offered"
                    );
        }
    }

    // Server: takes the client's offers by this server's preference (RFC 5764 section 4.1.1, RFC 7301 section 3.2). A
    // server that asks for DTLS-SRTP requires it.
    public void Select(Extensions extensions)
    {
        AcceptConnectionIds(extensions);
        AcceptRecordSizeLimit(extensions);
        if (!_settings.SrtpProfiles.IsEmpty)
        {
            List<SrtpProtectionProfile> offered = extensions.TryGet(
                ExtensionType.UseSrtp,
                out ReadOnlySpan<byte> srtp
            )
                ? HelloExtensions.ReadUseSrtp(srtp)
                : [];
            SrtpProtectionProfile chosen = _settings.SrtpProfiles.FirstOrDefault(offered.Contains);
            context.Negotiated.SrtpProfile =
                chosen != default
                    ? chosen
                    : throw DtlsException.HandshakeFailure(
                        "the client offers no SRTP protection profile this server uses"
                    );
        }

        if (
            !_settings.ApplicationProtocols.IsEmpty
            && extensions.TryGet(
                ExtensionType.ApplicationLayerProtocolNegotiation,
                out ReadOnlySpan<byte> alpn
            )
        )
        {
            List<SslApplicationProtocol> offered = HelloExtensions.ReadApplicationProtocols(alpn);
            SslApplicationProtocol chosen = _settings.ApplicationProtocols.FirstOrDefault(
                offered.Contains
            );
            context.Negotiated.ApplicationProtocol =
                chosen != default
                    ? chosen
                    : throw new DtlsException(
                        DtlsAlert.NoApplicationProtocol,
                        isRemote: false,
                        "The client offers no application protocol this server uses."
                    );
        }
    }

    // Server: what the ServerHello answers in both versions.
    public void AnswerConnectionIds(Extensions extensions)
    {
        if (!context.ConnectionIds.AreAgreed)
        {
            return;
        }

        _ = extensions.Add(
            ExtensionType.ConnectionId,
            HelloExtensions.ConnectionId(context.ConnectionIds.Local.Span)
        );
        if (context.ConnectionIds.ChecksReturnRoutability)
        {
            _ = extensions.Add(ExtensionType.ReturnRoutabilityCheck, []);
        }
    }

    // Server: what DTLS 1.2 answers in the ServerHello and DTLS 1.3 in EncryptedExtensions. A record size limit only
    // answers the client's (RFC 8449 section 4).
    public void Answer(Extensions extensions)
    {
        if (context.Negotiated.SrtpProfile is { } profile)
        {
            _ = extensions.Add(ExtensionType.UseSrtp, HelloExtensions.UseSrtp([profile]));
        }

        if (context.Negotiated.ApplicationProtocol is var protocol && protocol != default)
        {
            _ = extensions.Add(
                ExtensionType.ApplicationLayerProtocolNegotiation,
                HelloExtensions.ApplicationProtocols([protocol])
            );
        }

        if (_peerStatedRecordSizeLimit)
        {
            _ = extensions.Add(
                ExtensionType.RecordSizeLimit,
                HelloExtensions.RecordSizeLimit(_settings.RecordSizeLimit)
            );
        }
    }

    private void AcceptRecordSizeLimit(Extensions extensions)
    {
        if (extensions.TryGet(ExtensionType.RecordSizeLimit, out ReadOnlySpan<byte> limit))
        {
            _peerStatedRecordSizeLimit = true;
            context.Writer.PeerRecordLimit = HelloExtensions.ReadRecordSizeLimit(limit);
        }
    }
}
