using System.Net;
using System.Security.Cryptography;

namespace Dtls.Core.Listening;

// The clients of a listener, by the address each sends from and by the connection IDs it was given.
internal sealed class PeerTable
{
    private readonly Lock _lock = new();
    private readonly Dictionary<SocketAddress, ListenerPeer> _byAddress = [];
    private readonly Dictionary<byte[], ListenerPeer> _byConnectionId =
    [
        with(ConnectionIdComparer.Instance),
    ];
    private readonly HashSet<ListenerPeer> _all = [];

    public bool IsEmpty
    {
        get
        {
            lock (_lock)
            {
                return _all.Count == 0;
            }
        }
    }

    public ListenerPeer[] Snapshot()
    {
        lock (_lock)
        {
            return [.. _all];
        }
    }

    public ListenerPeer? Find(SocketAddress address)
    {
        lock (_lock)
        {
            return _byAddress.GetValueOrDefault(address);
        }
    }

    public ListenerPeer? Find(ReadOnlySpan<byte> connectionId)
    {
        lock (_lock)
        {
            _ = _byConnectionId
                .GetAlternateLookup<ReadOnlySpan<byte>>()
                .TryGetValue(connectionId, out ListenerPeer? peer);
            return peer;
        }
    }

    // Adds a client at its address; returns the one that was there, which hears no more from it.
    public ListenerPeer? Add(ListenerPeer peer)
    {
        lock (_lock)
        {
            _ = _all.Add(peer);
            _ = _byAddress.Remove(peer.Address, out ListenerPeer? before);
            _byAddress.Add(peer.Address, peer);
            return before;
        }
    }

    // The client has moved, as a record with its connection ID has shown.
    public void Move(ListenerPeer peer, SocketAddress from, SocketAddress to)
    {
        lock (_lock)
        {
            if (_all.Contains(peer))
            {
                Vacate(from, peer);
                _byAddress[to] = peer;
            }
        }
    }

    // Removes a client. The one it took the address from has it back when it is still there.
    public void Remove(ListenerPeer peer)
    {
        lock (_lock)
        {
            _ = _all.Remove(peer);
            if (
                Vacate(peer.Address, peer)
                && peer.Before is { } before
                && _all.Contains(before)
                && before.Address.Equals(peer.Address)
            )
            {
                _byAddress.Add(peer.Address, before);
            }

            foreach (byte[] id in peer.ConnectionIds)
            {
                _ = _byConnectionId.Remove(id);
            }
        }
    }

    // A connection ID no other client has.
    public byte[] NewConnectionId(ListenerPeer peer, int length)
    {
        if (length == 0)
        {
            return [];
        }

        lock (_lock)
        {
            byte[] id;
            do
            {
                id = RandomNumberGenerator.GetBytes(length);
            } while (!_byConnectionId.TryAdd(id, peer));

            peer.ConnectionIds.Add(id);
            return id;
        }
    }

    private bool Vacate(SocketAddress address, ListenerPeer peer) =>
        _byAddress.TryGetValue(address, out ListenerPeer? there)
        && ReferenceEquals(there, peer)
        && _byAddress.Remove(address);
}
