namespace Dtls.Core.Protocol;

// The datagram sizes tried when a path turns out to carry less than was assumed and nothing says how much (RFC 9147
// section 4.4). 548 bytes is what is left of the 576 every IPv4 path carries, below which no report is believed.
internal static class PathSizes
{
    private static readonly int[] _sizes = [1200, 548];

    // The next size under one the path did not carry; that size itself when there is none.
    public static int Below(int size) =>
        Array.Find(_sizes, s => s < size) is > 0 and var next ? next : size;
}
