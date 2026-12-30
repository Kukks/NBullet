# NBullet

Bulletproofs++ (BP++) zero-knowledge proof library for .NET.

Ported from [distributed-lab/bulletproofs](https://github.com/distributed-lab/bulletproofs) (Go) to C# with a modular, interface-based architecture that allows swapping elliptic curves and hash functions.

> **Experimental.** The library has functional tests and has not had an independent security audit.

## What are Bulletproofs++?

Bulletproofs++ is an advanced zero-knowledge proof protocol that lets you prove statements about committed values without revealing those values. Compared to the original Bulletproofs, BP++ achieves a **2-point efficiency gain** for single 64-bit range proofs (13 curve points vs 16).

This library implements:

| Protocol | Purpose | Key Use Case |
|----------|---------|--------------|
| **WNLA** | Weight Norm Linear Argument | Foundation for the other protocols |
| **Arithmetic Circuits** | Prove arbitrary constraint systems | General-purpose ZK proofs (e.g., `x + y = r` AND `x * y = z`) |
| **Reciprocal Range Proofs** | Prove a value is in `[0, 2^n)` | Confidential transactions, age verification |
| **NUMS Generators** | Deterministic nothing-up-my-sleeve points | Trustless setup for any protocol |
| **Selection Proofs** | Prove one-of-N membership without revealing which | Surjection proofs, anonymous credentials, voting |
| **Batch Verification** | Verify multiple proofs efficiently | High-throughput systems |
| **Confidential Transactions** | Range + one-hot + conservation; does **not** enforce asset surjection (legacy helper) | Privacy-preserving asset transfers (use only when asset binding is enforced elsewhere) |
| **Unified Confidential Transactions** | Range + one-hot + Schnorr 1-of-N asset surjection + conservation | Privacy-preserving asset transfers with enforced asset binding |

## Packages

| Package | Description | Dependencies |
|---------|-------------|--------------|
| **[NBullet](https://www.nuget.org/packages/NBullet/)** | Core protocol logic + interfaces + SHA-256 Fiat-Shamir | None |
| **[NBullet.Secp256k1](https://www.nuget.org/packages/NBullet.Secp256k1/)** | secp256k1 curve adapter (`IGroup`/`IScalar`/`IPoint`) | NBitcoin.Secp256k1 |
| **[NBullet.BouncyCastle](https://www.nuget.org/packages/NBullet.BouncyCastle/)** | P-521 curve adapter and BouncyCastle Fiat-Shamir engines, including SHA-512 and Keccak-256 | BouncyCastle.Cryptography |

The table describes this source tree. For P-521, use the [source example](#p-521-range-proof) below. This branch does not publish NuGet packages.

For released features:

```bash
# Core + secp256k1 (SHA-256 Fiat-Shamir included in core)
dotnet add package NBullet
dotnet add package NBullet.Secp256k1

# Optional Bouncy Castle transcript engines
dotnet add package NBullet.BouncyCastle
```

## Quick Start

### Range Proof (most common use case)

```csharp
using NBullet;
using NBullet.Secp256k1;

var group = Secp256k1Group.Instance;

// Deterministic NUMS generators — no trusted setup
var pub = NumsGenerator.CreateDeterministicReciprocalPublic(16, 16, group);

// Prover: commit to a value and prove it's in range [0, 2^64)
ulong value = 42;
var x = group.ScalarFromBigInteger(new System.Numerics.BigInteger(value));
var digits = NumberUtils.UInt64Hex(value, group);
var m = NumberUtils.HexMapping(digits, group);
var s = group.RandomScalar();

var priv = new ReciprocalPrivate { X = x, M = m, Digits = digits, S = s };
var commitment = Reciprocal.CommitValue(pub, priv.X, priv.S);

var proof = Reciprocal.ProveRange(pub, new Sha256FiatShamirEngine(), priv, group);
var error = Reciprocal.VerifyRange(pub, commitment, new Sha256FiatShamirEngine(), proof, group);
// error == null means proof is valid
```

### P-521 range proof

Use the .NET 8 SDK or newer with the .NET 8 runtime. From a fresh directory, check out the P-521 branch and run the test project.

```bash
git clone --branch feat/p521 https://github.com/Kukks/NBullet.git
cd NBullet
dotnet test NBullet.Tests/NBullet.Tests.csproj -c Release
dotnet new console -n NBulletExample -f net8.0
dotnet add NBulletExample/NBulletExample.csproj reference NBullet/NBullet.csproj NBullet.BouncyCastle/NBullet.BouncyCastle.csproj
```

Replace the console project's `Program.cs` with:

```csharp
using NBullet;
using NBullet.BouncyCastle;

var group = P521Group.Instance;
var pub = NumsGenerator.CreateDeterministicReciprocalPublic(16, 16, group);
ulong value = 42;
var digits = NumberUtils.UInt64Hex(value, group);
var priv = new ReciprocalPrivate
{
    X = group.ScalarFromBigInteger(value),
    M = NumberUtils.HexMapping(digits, group),
    Digits = digits,
    S = group.RandomScalar()
};

var commitment = Reciprocal.CommitValue(pub, priv.X, priv.S);
var proof = Reciprocal.ProveRange(pub, BouncyCastleFiatShamirEngine.CreateSha512(), priv, group);
var error = Reciprocal.VerifyRange(pub, commitment, BouncyCastleFiatShamirEngine.CreateSha512(), proof, group);
Console.WriteLine(error is null ? "Proof verified." : error.ToString());
```

Run it with `dotnet run --project NBulletExample`. Use matching curve and transcript hash settings for proving and verification. Create a fresh transcript for each operation.

P-521 scalars serialize to 66-byte fixed-width unsigned big-endian values. Finite points serialize to 67-byte compressed encodings, and infinity uses a 67-byte all-zero sentinel. P-521 uses NBullet's own deterministic generator and transcript conventions outside any standardized hash-to-curve suite. The adapter does not guarantee constant-time execution. Functional tests do not establish production readiness.

### NUMS Generators

Generate deterministic nothing-up-my-sleeve curve points with unknown discrete log:

```csharp
// Standard secondary Pedersen base H = hash_to_curve(serialize(G))
var h = NumsGenerator.StandardH(group);

// Application-specific generators with domain separation
var assetTag = NumsGenerator.ApplicationGenerator("BTC", new byte[] { 0x01 }, group);

// Vector of generators for protocol parameters
var generators = NumsGenerator.DeterministicGenerators("MyProtocol.GVec", 32, group);
```

### Selection Proof (one-of-N membership)

Prove that for each of K groups, exactly one of N elements was selected — without revealing which:

```csharp
// 2 groups, 3 elements each: group 0 selects element 1, group 1 selects element 2
var selections = new[]
{
    new[] { 0, 1, 0 },
    new[] { 0, 0, 1 }
};

var (proof, commitments) = SelectionProof.Prove(2, 3, selections,
    new Sha256FiatShamirEngine(), group);

var error = SelectionProof.Verify(2, 3, commitments, proof,
    new Sha256FiatShamirEngine(), group);
```

### Batch Verification

Verify multiple range proofs faster than checking individually:

```csharp
var items = proofs.Select((p, i) => new BatchVerifier.BatchItem
{
    Public = pub,
    ValueCommitment = commitments[i],
    Proof = p,
    FiatShamir = new Sha256FiatShamirEngine()
}).ToArray();

var error = BatchVerifier.VerifyBatch(items, group);
```

### Confidential Transactions (helper)

> **Note:** This helper proves one-hot selection but does **not** bind that selection to the asset generators. For a variant that enforces asset surjection via a Schnorr 1-of-N proof, use `UnifiedConfidentialTransaction` (same API shape).

The `ConfidentialTransaction` helper combines range proofs, selection proofs, and a conservation check for privacy-preserving asset transfers:

```csharp
// Build inputs/outputs with blinded asset tags and value commitments
var h = NumsGenerator.StandardH(group);
var G = group.Generator;

var inputs = new[] {
    new ConfidentialTxInput {
        ValueCommitment = ConfidentialTransaction.CommitValue(h, inputValueScalar, inputRv, G),
        BlindedAssetTag = ConfidentialTransaction.BlindAssetTag(assetGen, inputRa, group)
    }
};

var outputs = new[] {
    new ConfidentialTxOutput {
        ValueCommitment = ConfidentialTransaction.CommitValue(h, outputValueScalar, outputRv, G),
        BlindedAssetTag = ConfidentialTransaction.BlindAssetTag(assetGen, outputRa, group)
    }
};

var excess = G.ScalarMul(outputRv.Sub(inputRv));

var witness = new ConfidentialTxWitness {
    OutputValues = new ulong[] { outputValue },
    OutputValueBlindingFactors = new[] { outputRv },
    InputAssetBlindingFactors = new[] { inputRa },
    OutputAssetBlindingFactors = new[] { outputRa },
    MatchingInputIndices = new[] { 0 }
};

IFiatShamirEngine MakeFs() => new Sha256FiatShamirEngine();
var proof = ConfidentialTransaction.Prove(inputs, outputs, excess, witness, MakeFs, group);
var error = ConfidentialTransaction.Verify(inputs, outputs, excess, proof, MakeFs, group);
```

### Unified Confidential Transactions (with enforced asset surjection)

```csharp
// Same setup as ConfidentialTransaction
var proof = UnifiedConfidentialTransaction.Prove(inputs, outputs, excess, witness, MakeFs, group);
var error = UnifiedConfidentialTransaction.Verify(inputs, outputs, excess, proof, MakeFs, group);
```

The proof bundles range proofs, a one-hot selection proof, and per-output Schnorr 1-of-N asset-surjection proofs. Use this in preference to the legacy `ConfidentialTransaction` helper when asset binding must be enforced.

### Using Keccak-256 (matches Go implementation)

```csharp
using NBullet.BouncyCastle; // requires NBullet.BouncyCastle package

var proof = Reciprocal.ProveRange(pub, new KeccakFiatShamirEngine(), priv, group);
var error = Reciprocal.VerifyRange(pub, commitment, new KeccakFiatShamirEngine(), proof, group);
```

## Architecture

### Modular Design

NBullet is split into three packages so you only pull in the dependencies you need:

```
NBullet (core)                    NBullet.Secp256k1           NBullet.BouncyCastle
  IGroup, IScalar, IPoint           Secp256k1Group              KeccakFiatShamirEngine
  IFiatShamirEngine                 Secp256k1Scalar             BouncyCastleFiatShamirEngine
  Sha256FiatShamirEngine            Secp256k1Point              P521Group
  Protocol logic (WNLA,                                       P521Scalar, P521Point
  Circuits, Range Proofs,
  Selection, NUMS, Batch)
  VectorMath, NumberUtils
       ^                               ^
       | (no deps)                      | (NBitcoin.Secp256k1)
       +--------------------------------+
```

#### Curve Abstraction (`IGroup`, `IScalar`, `IPoint`)

All protocol logic is written against these interfaces:

```csharp
public interface IGroup
{
    BigInteger Order { get; }
    int FieldBitLength { get; }
    IPoint Generator { get; }
    IPoint Infinity { get; }
    IScalar ScalarFromInt(int v);
    IScalar ScalarFromBigInteger(BigInteger v);
    IScalar ScalarFromBytes(byte[] bytes);
    IScalar RandomScalar();
    IPoint RandomPoint();
    IScalar Pow(IScalar x, int y);
    IPoint? TryParsePoint(byte[] serialized);
}

public interface IScalar
{
    IScalar Add(IScalar other);
    IScalar Sub(IScalar other);
    IScalar Mul(IScalar other);
    IScalar Inv();
    IScalar Negate();
    byte[] ToBytes();
    // ...
}

public interface IPoint
{
    IPoint Add(IPoint other);
    IPoint ScalarMul(IScalar scalar);
    byte[] Serialize();
    // ...
}
```

The included adapters provide **secp256k1** via `NBitcoin.Secp256k1` and **P-521** via `BouncyCastle.Cryptography`. To add a curve, implement `IGroup`, `IScalar`, and `IPoint`.

#### Hash Abstraction (`IFiatShamirEngine`)

The Fiat-Shamir transcript engine is pluggable:

```csharp
// SHA-256 (built-in, no extra dependencies)
var fs = new Sha256FiatShamirEngine();

// Keccak-256 (requires NBullet.BouncyCastle package, matches original Go implementation)
var fs = new KeccakFiatShamirEngine();

// SHA-512 (requires NBullet.BouncyCastle package)
var fs = BouncyCastleFiatShamirEngine.CreateSha512();

// Any BouncyCastle IDigest (requires NBullet.BouncyCastle package)
var fs = new BouncyCastleFiatShamirEngine(
    new Blake2bDigest(256),
    d => new Blake2bDigest((Blake2bDigest)d)
);
```

### Project Structure

```
NBullet/                                # Core (zero external dependencies)
  IGroup.cs, IScalar.cs, IPoint.cs        Curve abstraction
  IFiatShamirEngine.cs                    Hash abstraction
  Sha256FiatShamirEngine.cs               Built-in SHA-256 Fiat-Shamir engine
  Types.cs                                Proof structures & public parameters
  Wnla.cs                                 Weight Norm Linear Argument protocol
  ArithmeticCircuit.cs                    Arithmetic circuit proofs
  Reciprocal.cs                           Reciprocal range proofs
  NumsGenerator.cs                        Deterministic NUMS point generation
  SelectionProof.cs                       One-hot selection (membership) proofs
  AssetSurjection.cs                      Schnorr 1-of-N asset binding (CDS '94)
  MsmAccumulator.cs                       Multi-scalar accumulator for batched verification
  BatchVerifier.cs                        Batch verification for multiple proofs
  ConfidentialTransaction.cs              Legacy CT helper (range + one-hot + conservation, NO asset binding)
  UnifiedConfidentialTransaction.cs       CT with enforced asset surjection
  VectorMath.cs                           Vector/matrix arithmetic helpers
  NumberUtils.cs                          Hex decomposition utilities

NBullet.Secp256k1/                   # secp256k1 curve adapter
  Secp256k1Group.cs                    IGroup for secp256k1
  Secp256k1Scalar.cs                   IScalar for secp256k1
  Secp256k1Point.cs                    IPoint for secp256k1

NBullet.BouncyCastle/                # P-521 and BouncyCastle Fiat-Shamir engines
  P521Group.cs                        P-521 group, scalar, and point adapters
  KeccakFiatShamirEngine.cs            Keccak-256, SHA-512, and generic IDigest support

NBullet.Tests/                              # All tests
  WnlaTests.cs                              WNLA proof round-trip
  ArithmeticCircuitTests.cs                 Circuit proofs (addition/multiplication, binary range)
  ReciprocalTests.cs                        Reciprocal range proof for uint64
  NumsGeneratorTests.cs                     NUMS derivation, determinism, domain separation
  SelectionProofTests.cs                    One-hot selection proof round-trips + negatives
  AssetSurjectionTests.cs                   Schnorr 1-of-N round-trip + tamper rejection
  MsmAccumulatorTests.cs                    MSM accumulator behavior
  BatchVerifierTests.cs                     Batch verification (range + confidential)
  ConfidentialTransactionTests.cs           Confidential transaction end-to-end (legacy helper)
  UnifiedConfidentialTransactionTests.cs    CT with enforced asset surjection
  FiatShamirTests.cs                        Fiat-Shamir determinism (SHA-256 + Keccak)
  NumberUtilsTests.cs                       Hex conversion
  P521Tests.cs                              P-521 adapter and proof tests
```

### Protocol Overview

```
  ConfidentialTransaction (legacy helper, no asset binding)
  UnifiedConfidentialTransaction (with Schnorr 1-of-N asset surjection)
         |
         | combine
         v
  Range Proof (Reciprocal)  +  Selection Proof  +  AssetSurjection*  +  Conservation Check
                                                     (* unified only)
         |                          |
         | constructs constraints   | builds one-hot circuit
         v                          v
  Arithmetic Circuit (ProveCircuit / VerifyCircuit)
         |
         | final verification via
         v
  WNLA (ProveWNLA / VerifyWNLA)
         |
         | built on
         v
  IGroup (scalar/point operations on the chosen curve)
         |
         | generators from
         v
  NumsGenerator (deterministic hash_to_curve)
```

**WNLA** is the recursive core: it proves knowledge of vectors `l`, `n` satisfying a commitment `C = v*G + <l, H> + <n, G>` where `v = <c, l> + |n^2|_mu`. Each recursion halves the vector lengths, producing a logarithmic-size proof.

**Arithmetic Circuits** encode constraint systems `Wm * w = wl o wr` (Hadamard product) and `Wl * w + v + al = 0` (linear constraints), then reduce them to a single WNLA instance.

**Reciprocal Range Proofs** decompose a value into hex digits, construct an arithmetic circuit proving the decomposition is valid and each digit is in `[0, 15]`, and produce a compact proof.

**NUMS Generators** derive curve points deterministically for Pedersen commitment bases, generator vectors, and application-specific asset tags.

**Selection Proofs** prove that for each of K groups, exactly one of N binary variables is 1 (one-hot selection). This is a general-purpose primitive useful for surjection proofs, anonymous set membership, voting protocols, and credential systems.

**Batch Verification** allows verifying multiple independent proofs faster than checking each one individually, using randomized linear combinations of verification equations.

**Confidential Transactions** is a helper that composes range proofs, selection proofs, and a balance (conservation) check for privacy-preserving asset transfers with blinded amounts and asset tags. The legacy `ConfidentialTransaction` does **not** enforce that an output's asset matches one of the inputs' assets — it only proves that the prover knows a one-hot selection vector. `UnifiedConfidentialTransaction` is the variant that adds a Schnorr 1-of-N asset-surjection proof to actually bind the selection to the asset generators.

**Asset Surjection (Schnorr 1-of-N)** is a standalone Cramer-Damgård-Schoenmakers OR-proof primitive that proves an output's blinded asset tag differs from some input's blinded asset tag by only a known scalar — hiding which input matched.

## Differences from the Go Implementation

| Aspect | Go (original) | C# (this library) |
|--------|---------------|-------------------|
| Curve | BN256 | secp256k1 and P-521 |
| Architecture | Concrete types, single package | Interface-based, split into adapter packages |
| Hash | Keccak-256 only | Pluggable (SHA-256 built in, Keccak-256 and SHA-512 via adapter) |
| NUMS generators | N/A | Deterministic generator derivation |
| Selection proofs | N/A | General one-hot membership proofs |
| Batch verification | N/A | Multi-proof batch verifier |
| Confidential transactions | N/A | Helper combining range + surjection + conservation |
| Cross-compatibility | - | None (different curve = different proofs) |

## CI/CD

GitHub Actions automatically builds, tests, and publishes all three NuGet packages when their version in the respective `.csproj` changes on `main`. Add a `NUGET_API_KEY` secret to enable publishing.

## License

MIT - see [LICENSE](LICENSE).

## Credits

- Original Go implementation: [distributed-lab/bulletproofs](https://github.com/distributed-lab/bulletproofs)
- Based on the [Bulletproofs++](https://eprint.iacr.org/2022/510) paper by Liam Eagen and Sanket Kanjalkar.
