namespace Dtls.Core.Protocol;

// The pre-shared key a server takes, and its place among those the client offered.
internal sealed record SelectedPsk(Psk13 Psk, int Index);
