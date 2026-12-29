namespace NBullet;

public static class DigestExpansion
{
    internal static byte[] Expand(byte[] digest, int length, Func<byte[], byte[]> hash)
    {
        if (digest.Length == length) return digest;
        if (digest.Length > length) return digest[..length];

        var output = new byte[length];
        var block = new byte[digest.Length + 1];
        digest.CopyTo(block, 0);
        for (int offset = 0, counter = 0; offset < length; counter++)
        {
            block[^1] = checked((byte)counter);
            var chunk = hash(block);
            if (chunk.Length == 0) throw new ArgumentException("Empty digest.", nameof(hash));
            var take = Math.Min(chunk.Length, length - offset);
            Array.Copy(chunk, 0, output, offset, take);
            offset += take;
        }
        return output;
    }

    public static IScalar ToChallenge(byte[] digest, IGroup group, Func<byte[], byte[]> hash)
    {
        var orderBits = (int)group.Order.GetBitLength();
        if (orderBits <= 256)
        {
            // Preserve the original left padding and prefix truncation for all legacy digests.
            if (digest.Length >= 32) return group.ScalarFromBytes(digest.Length == 32 ? digest : digest[..32]);
            var padded = new byte[32];
            digest.CopyTo(padded, 32 - digest.Length);
            return group.ScalarFromBytes(padded);
        }

        return group.ScalarFromBytes(Expand(digest, (orderBits + 7) / 8 + 16, hash));
    }
}
