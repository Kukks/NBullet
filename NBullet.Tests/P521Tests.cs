using System.Numerics;
using System.Security.Cryptography;
using NBullet.BouncyCastle;
using NBullet.Secp256k1;
using Org.BouncyCastle.Crypto.Digests;

namespace NBullet.Tests;

public class P521Tests
{
    private static readonly IGroup Group = P521Group.Instance;

    public static IFiatShamirEngine MakeFs(string engine) => engine switch
    {
        "sha512" => BouncyCastleFiatShamirEngine.CreateSha512(),
        "keccak" => new KeccakFiatShamirEngine(),
        _ => new Sha256FiatShamirEngine()
    };

    [Fact]
    public void ScalarMul_MatchesDotNetKeyDerivation()
    {
        for (int i = 0; i < 5; i++)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP521);
            var expected = key.ExportParameters(true);

            var actual = Group.Generator.ScalarMul(Group.ScalarFromBytes(expected.D!)).Serialize();

            Assert.Equal((expected.Q.Y![^1] & 1) == 1 ? 0x03 : 0x02, actual[0]);
            Assert.Equal(expected.Q.X, actual[1..]);
        }
    }

    [Fact]
    public void ScalarArithmetic_MatchesBigInteger()
    {
        var n = Group.Order;
        BigInteger Mod(BigInteger v) => ((v % n) + n) % n;
        var a = Group.RandomScalar();
        var b = Group.RandomScalar();
        var (x, y) = (a.ToBigInteger(), b.ToBigInteger());

        Assert.Equal(Mod(x + y), a.Add(b).ToBigInteger());
        Assert.Equal(Mod(x - y), a.Sub(b).ToBigInteger());
        Assert.Equal(Mod(x * y), a.Mul(b).ToBigInteger());
        Assert.Equal(Mod(-x), a.Negate().ToBigInteger());
        Assert.Equal(BigInteger.One, a.Mul(a.Inv()).ToBigInteger());
        Assert.Equal(BigInteger.ModPow(x, 5, n), Group.Pow(a, 5).ToBigInteger());
        Assert.Equal(BigInteger.One, Group.Pow(a, -3).Mul(Group.Pow(a, 3)).ToBigInteger());
        Assert.Equal(n - 1, Group.ScalarFromInt(-1).ToBigInteger());
        Assert.Equal(n - 1, Group.ScalarFromBigInteger(-1).ToBigInteger());
        Assert.True(Group.ScalarFromBigInteger(n).IsZero);
        Assert.Equal(66, Group.ScalarFromInt(1).ToBytes().Length);
    }

    [Fact]
    public void ScalarEncoding_RoundTripsAtTheOrderBoundary()
    {
        var max = Group.ScalarFromBigInteger(Group.Order - 1);
        var encoded = max.ToBytes();
        Assert.Equal(66, encoded.Length);
        Assert.Equal(1, encoded[0]);
        Assert.Equal(max, Group.ScalarFromBytes(encoded));
        Assert.Equal(new byte[66], Group.ScalarFromInt(0).ToBytes());
        Assert.Equal(Group.ScalarFromInt(1), Group.ScalarFromBytes([1]));
    }

    [Fact]
    public void Points_RoundTripAndRejectInvalidEncodings()
    {
        var p = Group.RandomPoint();
        var bytes = p.Serialize();

        Assert.Equal(67, bytes.Length);
        Assert.True(p.Eq(Group.TryParsePoint(bytes)!));
        Assert.True(p.Add(p.ScalarMul(Group.ScalarFromInt(-1))).IsInfinity);
        Assert.True(p.Add(p).Eq(p.ScalarMul(Group.ScalarFromInt(2))));
        Assert.True(Group.Infinity.Add(p).Eq(p));
        Assert.Equal(new byte[67], Group.Infinity.Serialize());

        Assert.Null(Group.TryParsePoint(new byte[67]));
        Assert.Null(Group.TryParsePoint(bytes[..66]));
        Assert.Null(Group.TryParsePoint(bytes.Append((byte)0).ToArray()));
        var outOfField = Enumerable.Repeat((byte)0xFF, 67).ToArray();
        outOfField[0] = 0x02;
        Assert.Null(Group.TryParsePoint(outOfField));
    }

    [Theory]
    [InlineData(0UL, "sha512")]
    [InlineData(42UL, "sha256")]
    [InlineData(42UL, "keccak")]
    [InlineData(ulong.MaxValue, "sha512")]
    public void RangeProof_RoundTripsAndBindsToCommitment(ulong value, string engine)
    {
        var pub = NumsGenerator.CreateDeterministicReciprocalPublic(16, 16, Group);
        var digits = NumberUtils.UInt64Hex(value, Group);
        var priv = new ReciprocalPrivate
        {
            X = Group.ScalarFromBigInteger(value),
            M = NumberUtils.HexMapping(digits, Group),
            Digits = digits,
            S = Group.RandomScalar()
        };
        var commitment = Reciprocal.CommitValue(pub, priv.X, priv.S);

        var proof = Reciprocal.ProveRange(pub, MakeFs(engine), priv, Group);

        Assert.Null(Reciprocal.VerifyRange(pub, commitment, MakeFs(engine), proof, Group));
        Assert.NotNull(Reciprocal.VerifyRange(pub, commitment.Add(pub.G), MakeFs(engine), proof, Group));
    }

    [Theory]
    [InlineData("sha256")]
    [InlineData("sha512")]
    [InlineData("keccak")]
    public void Transcript_AbsorbsWholeScalarAndFillsTheOrder(string engine)
    {
        IScalar Challenge(int absorbed)
        {
            var fs = MakeFs(engine);
            fs.AddScalar(Group.ScalarFromInt(absorbed));
            return fs.GetChallenge(Group);
        }

        Assert.NotEqual(Challenge(1), Challenge(2));
        Assert.Contains(Enumerable.Range(0, 8), i => Challenge(i).ToBigInteger().GetBitLength() > 512);
    }

    [Fact]
    public void HashToCurve_YieldsDistinctPointsOnCurve()
    {
        var points = NumsGenerator.DeterministicGenerators("P521.Test", 16, Group);

        Assert.All(points, p => Assert.NotNull(Group.TryParsePoint(p.Serialize())));
        Assert.Equal(16, points.Select(p => Convert.ToHexString(p.Serialize())).Distinct().Count());
    }
}

public class Secp256k1CompatibilityTests
{
    private static readonly IGroup Group = Secp256k1Group.Instance;

    [Theory]
    [InlineData("sha256", "37C395CF0F3CDD8E2F686B396824A543F407B65ED38BF20B18DC4F9CBF1A953D",
        "4A01A318CC5AAC5453C67F73F4C0C26058ADFA2FF1C937C71481BCC6F93EB5F4")]
    [InlineData("keccak", "669C9FABA969BC64104D4F5297DC963F808D5D3037E90E655081E519A47BF72E",
        "49FAB64F7E3C3954B705821D8DDE308A0CF8EB1C4533F634B26B0E91F482557F")]
    public void Challenges_AreUnchanged(string engine, string first, string second)
    {
        var fs = P521Tests.MakeFs(engine);
        fs.AddPoint(Group.Generator);
        fs.AddScalar(Group.ScalarFromInt(7));

        Assert.Equal(first, Convert.ToHexString(fs.GetChallenge(Group).ToBytes()));
        Assert.Equal(second, Convert.ToHexString(fs.GetChallenge(Group).ToBytes()));
    }

    [Fact]
    public void ShortDigests_KeepTheirOriginalLeftPadding()
    {
        var fs = new BouncyCastleFiatShamirEngine(new Sha224Digest(), d => new Sha224Digest((Sha224Digest)d));
        var digest = new Sha224Digest();
        var counter = Group.ScalarFromInt(1).ToBytes();
        digest.BlockUpdate(counter, 0, counter.Length);
        var expected = new byte[32];
        digest.DoFinal(expected, expected.Length - digest.GetDigestSize());
        Assert.Equal(expected, fs.GetChallenge(Group).ToBytes());
    }

    [Fact]
    public void Generators_AreUnchanged()
    {
        Assert.Equal("028CD53679F3E0941C789F71640F479F9D1EE5660CBA5B1AB19E1EA309F4305A62",
            Convert.ToHexString(NumsGenerator.StandardH(Group).Serialize()));
        Assert.Equal("021D925E16A2701643FA9738676716A9CD57C65A7F83A9E5596B1A3DC151B52E86",
            Convert.ToHexString(NumsGenerator.ApplicationGenerator("BTC", new byte[] { 1 }, Group).Serialize()));
    }
}

public class P521ArithmeticCircuitTests : ArithmeticCircuitTests { protected override IGroup _group => P521Group.Instance; }
public class P521AssetSurjectionTests : AssetSurjectionTests { protected override IGroup _group => P521Group.Instance; }
public class P521BatchVerifierTests : BatchVerifierTests { protected override IGroup _group => P521Group.Instance; }
public class P521ConfidentialTransactionTests : ConfidentialTransactionTests { protected override IGroup _group => P521Group.Instance; }
public class P521MsmAccumulatorTests : MsmAccumulatorTests { protected override IGroup _group => P521Group.Instance; }
public class P521NumberUtilsTests : NumberUtilsTests { protected override IGroup _group => P521Group.Instance; }
public class P521NumsGeneratorTests : NumsGeneratorTests { protected override IGroup _group => P521Group.Instance; }
public class P521ReciprocalTests : ReciprocalTests { protected override IGroup _group => P521Group.Instance; }
public class P521SelectionProofTests : SelectionProofTests { protected override IGroup _group => P521Group.Instance; }
public class P521UnifiedConfidentialTransactionTests : UnifiedConfidentialTransactionTests { protected override IGroup _group => P521Group.Instance; }
public class P521WnlaTests : WnlaTests { protected override IGroup _group => P521Group.Instance; }
