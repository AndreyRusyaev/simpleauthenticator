using System.Buffers.Binary;

namespace simpleauthenticator;

/// <summary>
/// Implements HOTP tokens generation according to RFC 4226: https://www.rfc-editor.org/rfc/rfc4226.
/// </summary>
public static class Hotp
{
    public const int DefaultTokenLength = 6;

    public const HmacAlgorithm DefaultHmacAlgorithm = HmacAlgorithm.Sha1;

    public static HotpToken Generate(
        ReadOnlySpan<byte> secretKey,
        long counter,
        int? tokenLength = null,
        HmacAlgorithm? hmacAlgorithm = null)
    {
        Span<byte> counterBytes = stackalloc byte[8];

        BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);

        return Generate(secretKey, counterBytes, tokenLength ?? DefaultTokenLength, hmacAlgorithm ?? DefaultHmacAlgorithm);
    }

    public static HotpToken Generate(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> counterBytes,
        int tokenLength,
        HmacAlgorithm hmacAlgorithm)
    {
        if (secretKey.Length == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(secretKey), secretKey.Length, "Secret key should be at least 1 byte length");
        }

        if (counterBytes.Length != 8)
        {
            throw new ArgumentOutOfRangeException(nameof(counterBytes), counterBytes.Length, "Counter byte array size must be exactly 8 bytes");
        }

        if (tokenLength < 1 || tokenLength > 8)
        {
            throw new ArgumentOutOfRangeException(nameof(tokenLength), tokenLength, "Token length must be between 1 and 8");
        }

        // Allocate the maximum possible hash size
        Span<byte> digest = stackalloc byte[64];

        int digestLength;
        switch (hmacAlgorithm)
        {
            case HmacAlgorithm.Sha1:
                digestLength = HMACSHA1.HashData(secretKey, counterBytes, digest);
                break;
            case HmacAlgorithm.Sha2_256:
                digestLength = HMACSHA256.HashData(secretKey, counterBytes, digest);
                break;
            case HmacAlgorithm.Sha2_512:
                digestLength = HMACSHA512.HashData(secretKey, counterBytes, digest);
                break;
            case HmacAlgorithm.Sha3_256:
                digestLength = HMACSHA3_256.HashData(secretKey, counterBytes, digest);
                break;
            case HmacAlgorithm.Sha3_512:
                digestLength = HMACSHA3_512.HashData(secretKey, counterBytes, digest);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(hmacAlgorithm), $"Algorithm '{hmacAlgorithm}' is not supported.");
        }

        return new HotpToken(
            Truncate(digest[..digestLength]) % FastPow10(tokenLength),
            tokenLength);
    }

    private static int Truncate(ReadOnlySpan<byte> digest)
    {
        /*
        RFC4226:
        5.3.  Generating an HOTP Value
        ...
        The Truncate function performs Step 2 and Step 3, i.e., the dynamic
        truncation and then the reduction modulo 10^Digit.  The purpose of
        the dynamic offset truncation technique is to extract a 4-byte
        dynamic binary code from a 160-bit (20-byte) HMAC-SHA-1 result.

        DT(String) // String = String[0]...String[19]
        Let OffsetBits be the low-order 4 bits of String[19]
        Offset = StToNum(OffsetBits) // 0 <= OffSet <= 15
        Let P = String[OffSet]...String[OffSet+3]
        Return the Last 31 bits of P
        */

        var offset = digest[digest.Length - 1] & 0xf; // last byte

        var token = (uint)((digest[offset] & 0x7f) << 24)
            | (uint)((digest[offset + 1] & 0xff) << 16)
            | (uint)((digest[offset + 2] & 0xff) << 8)
            | (uint)(digest[offset + 3] & 0xff);

        return (int)token;
    }

    private static int FastPow10(int multiplier)
    {
        // Manually unrolled multiplication by 10
        return multiplier switch
        {
            1 => 10,
            2 => 100,
            3 => 1_000,
            4 => 10_000,
            5 => 100_000,
            6 => 1_000_000,
            7 => 10_000_000,
            8 => 100_000_000,
            _ => throw new ArgumentOutOfRangeException(nameof(multiplier), multiplier, "Value must be between 1 and 8.")
        };
    }
}
