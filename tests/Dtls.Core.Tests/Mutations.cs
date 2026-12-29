namespace Dtls.Core.Tests;

// Damaged copies of genuine input, the same ones for the same Random seed.
internal static class Mutations
{
    // Bit flips, truncations, extensions, splices of another seed, fields at an extreme, and random bytes.
    public static byte[] Mutate(Random random, byte[] seed, IReadOnlyList<byte[]> seeds)
    {
        byte[] data = [.. seed];
        switch (random.Next(6))
        {
            case 0 when data.Length > 0:
                for (int i = random.Next(1, 9); i > 0; i--)
                {
                    data[random.Next(data.Length)] ^= (byte)(1 << random.Next(8));
                }

                return data;
            case 1:
                return data[..random.Next(data.Length + 1)];
            case 2:
                return [.. data, .. Noise(random, random.Next(1, 64))];
            case 3:
                byte[] other = seeds[random.Next(seeds.Count)];
                return
                [
                    .. data.AsSpan(0, random.Next(data.Length + 1)),
                    .. other.AsSpan(random.Next(other.Length + 1)),
                ];
            case 4 when data.Length > 0:
                // The first byte of most length and count fields.
                data[random.Next(data.Length)] =
                    random.Next(2) == 0 ? byte.MaxValue : byte.MinValue;
                return data;
            default:
                return Noise(random, random.Next(256));
        }
    }

    private static byte[] Noise(Random random, int length)
    {
        byte[] noise = new byte[length];
        random.NextBytes(noise);
        return noise;
    }
}
