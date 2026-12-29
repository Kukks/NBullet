using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;

namespace NBullet.BouncyCastle;

/// <summary>
/// Fiat-Shamir engine backed by any BouncyCastle IDigest.
/// Absorbs points and scalars into a running hash state; squeezes challenges
/// by cloning the state (so the transcript continues absorbing after each challenge).
/// </summary>
public sealed class BouncyCastleFiatShamirEngine : IFiatShamirEngine
{
    private readonly IDigest _digest;
    private readonly Func<IDigest, IDigest> _cloner;
    private int _counter;

    /// <param name="digest">The digest instance to use (e.g. KeccakDigest, Sha256Digest).</param>
    /// <param name="cloner">A function that creates a snapshot copy of the digest state.</param>
    public BouncyCastleFiatShamirEngine(IDigest digest, Func<IDigest, IDigest> cloner)
    {
        _digest = digest;
        _cloner = cloner;
    }

    /// <summary>Creates a Keccak-256 backed engine (matches the original Go implementation).</summary>
    public static BouncyCastleFiatShamirEngine CreateKeccak() =>
        new(new KeccakDigest(256), d => new KeccakDigest((KeccakDigest)d));

    /// <summary>Creates a SHA-256 backed engine using BouncyCastle's SHA-256.</summary>
    public static BouncyCastleFiatShamirEngine CreateSha256() =>
        new(new Sha256Digest(), d => new Sha256Digest((Sha256Digest)d));

    public static BouncyCastleFiatShamirEngine CreateSha512() =>
        new(new Sha512Digest(), d => new Sha512Digest((Sha512Digest)d));

    public void AddPoint(IPoint p)
    {
        var bytes = p.Serialize();
        _digest.BlockUpdate(bytes, 0, bytes.Length);
    }

    public void AddScalar(IScalar s)
    {
        var bytes = s.ToBytes();
        _digest.BlockUpdate(bytes, 0, bytes.Length);
    }

    public IScalar GetChallenge(IGroup group)
    {
        _counter++;
        AddScalar(group.ScalarFromInt(_counter));

        var clone = _cloner(_digest);
        var transcriptHash = new byte[clone.GetDigestSize()];
        clone.DoFinal(transcriptHash, 0); // also resets the clone, which then serves as a fresh digest

        return DigestExpansion.ToChallenge(transcriptHash, group, block =>
        {
            var hash = new byte[clone.GetDigestSize()];
            clone.BlockUpdate(block, 0, block.Length);
            clone.DoFinal(hash, 0);
            return hash;
        });
    }
}

/// <summary>
/// Convenience alias: Keccak-256 Fiat-Shamir engine matching the original Go implementation.
/// </summary>
public sealed class KeccakFiatShamirEngine : IFiatShamirEngine
{
    private readonly BouncyCastleFiatShamirEngine _inner = BouncyCastleFiatShamirEngine.CreateKeccak();

    public void AddPoint(IPoint p) => _inner.AddPoint(p);
    public void AddScalar(IScalar s) => _inner.AddScalar(s);
    public IScalar GetChallenge(IGroup group) => _inner.GetChallenge(group);
}
