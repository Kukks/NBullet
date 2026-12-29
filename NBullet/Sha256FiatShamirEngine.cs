using System.Security.Cryptography;

namespace NBullet;

/// <summary>
/// Fiat-Shamir engine using .NET's built-in SHA-256. Zero external dependencies.
/// Keeps a running transcript of all absorbed data and hashes the full buffer on each challenge.
/// </summary>
public sealed class Sha256FiatShamirEngine : IFiatShamirEngine
{
    private readonly MemoryStream _transcript = new();
    private int _counter;

    public void AddPoint(IPoint p) => Write(p.Serialize());

    public void AddScalar(IScalar s) => Write(s.ToBytes());

    public IScalar GetChallenge(IGroup group)
    {
        _counter++;
        AddScalar(group.ScalarFromInt(_counter));

        return DigestExpansion.ToChallenge(SHA256.HashData(_transcript.ToArray()), group, SHA256.HashData);
    }

    private void Write(byte[] data) => _transcript.Write(data, 0, data.Length);
}
