using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Utilities;
using BcInteger = Org.BouncyCastle.Math.BigInteger;
using BigInteger = System.Numerics.BigInteger;

namespace NBullet.BouncyCastle;

/// <summary>NIST P-521 (secp521r1). This adapter does not guarantee constant-time execution.</summary>
public sealed class P521Group : IGroup
{
    internal const int ScalarLength = 66;
    internal const int PointLength = 67;

    private static readonly X9ECParameters Parameters = CustomNamedCurves.GetByName("secp521r1");
    internal static readonly BcInteger N = Parameters.N;

    private static readonly Org.BouncyCastle.Security.SecureRandom Random = new();
    public static readonly P521Group Instance = new();

    public int FieldBitLength => Parameters.Curve.FieldSize;

    public BigInteger Order { get; } = new(N.ToByteArrayUnsigned(), isUnsigned: true, isBigEndian: true);

    public IPoint Generator { get; } = new P521Point(Parameters.G);

    public IPoint Infinity { get; } = new P521Point(Parameters.Curve.Infinity);

    public IScalar ScalarFromInt(int v) => new P521Scalar(BcInteger.ValueOf(v));

    public IScalar ScalarFromBigInteger(BigInteger v) =>
        new P521Scalar(new BcInteger(v.ToByteArray(isUnsigned: false, isBigEndian: true)));

    public IScalar ScalarFromBytes(byte[] bytes) => new P521Scalar(new BcInteger(1, bytes));

    public IScalar RandomScalar() =>
        new P521Scalar(BigIntegers.CreateRandomInRange(BcInteger.One, N.Subtract(BcInteger.One), Random));

    public IPoint RandomPoint() => Generator.ScalarMul(RandomScalar());

    public IScalar Pow(IScalar x, int y) =>
        new P521Scalar(((P521Scalar)x).Value.ModPow(BcInteger.ValueOf(y), N));

    public IPoint? TryParsePoint(byte[] serialized)
    {
        if (serialized.Length != PointLength || serialized[0] is not (0x02 or 0x03))
            return null;

        try
        {
            return new P521Point(Parameters.Curve.DecodePoint(serialized));
        }
        catch (ArgumentException)
        {
            return null;
        }
    }
}

public sealed class P521Scalar : IScalar
{
    public readonly BcInteger Value;

    public P521Scalar(BcInteger value) => Value = value.Mod(P521Group.N);

    public IScalar Add(IScalar other) => new P521Scalar(Value.Add(((P521Scalar)other).Value));
    public IScalar Sub(IScalar other) => new P521Scalar(Value.Subtract(((P521Scalar)other).Value));
    public IScalar Mul(IScalar other) => new P521Scalar(Value.Multiply(((P521Scalar)other).Value));
    public IScalar Inv() => new P521Scalar(Value.ModInverse(P521Group.N));
    public IScalar Negate() => new P521Scalar(Value.Negate());

    public bool IsZero => Value.SignValue == 0;

    public byte[] ToBytes() => BigIntegers.AsUnsignedByteArray(P521Group.ScalarLength, Value);

    public BigInteger ToBigInteger() => new(Value.ToByteArrayUnsigned(), isUnsigned: true, isBigEndian: true);

    public override bool Equals(object? obj) => obj is P521Scalar other && Value.Equals(other.Value);
    public override int GetHashCode() => Value.GetHashCode();
}

public sealed class P521Point : IPoint
{
    public readonly ECPoint Value;

    internal P521Point(ECPoint value) => Value = value;

    public IPoint Add(IPoint other) => new P521Point(Value.Add(((P521Point)other).Value));

    public IPoint ScalarMul(IScalar scalar) => new P521Point(Value.Multiply(((P521Scalar)scalar).Value));

    public byte[] Serialize() => IsInfinity ? new byte[P521Group.PointLength] : Value.GetEncoded(true);

    public bool IsInfinity => Value.IsInfinity;

    public bool Eq(IPoint other) => Value.Equals(((P521Point)other).Value);

    public override bool Equals(object? obj) => obj is P521Point other && Eq(other);
    public override int GetHashCode() => Value.GetHashCode();
}
