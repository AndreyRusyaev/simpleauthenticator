namespace simpleauthenticator;

/// <summary>
/// Implements HOTP tokens generation according RFC4226: https://www.rfc-editor.org/rfc/rfc4226.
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

        WriteAsBigEndianBytes(counter, counterBytes);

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

        var transformResult = GenerateDigest(secretKey, counterBytes, hmacAlgorithm);

        return new HotpToken(
            (int)Truncate(transformResult, tokenLength),
            tokenLength);
    }

    private static byte[] GenerateDigest(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, HmacAlgorithm hmacAlgorithm)
    {
        switch (hmacAlgorithm)
        {
            case HmacAlgorithm.Sha1:
                return HMACSHA1.HashData(key, data);
            case HmacAlgorithm.Sha2_256:
                return HMACSHA256.HashData(key, data);
            case HmacAlgorithm.Sha2_512:
                return HMACSHA512.HashData(key, data);
            case HmacAlgorithm.Sha3_256:
                return HMACSHA3_256.HashData(key, data);
            case HmacAlgorithm.Sha3_512:
                return HMACSHA3_512.HashData(key, data);
            default:
                throw new ArgumentOutOfRangeException(nameof(hmacAlgorithm), $"Algorithm '{hmacAlgorithm}' is not supported.");
        }
    }

    private static uint Truncate(ReadOnlySpan<byte> digest, int tokenLength)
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

        return token % (uint)Math.Pow(10, tokenLength);
    }

    private static void WriteAsBigEndianBytes(long input, Span<byte> bytes)
    {
        if (bytes.Length < 8)
        {
            throw new ArgumentOutOfRangeException("Bytes span should be at least 8 bytes long");
        }

        bytes[0] = (byte)(input >> 56);
        bytes[1] = (byte)(input >> 48);
        bytes[2] = (byte)(input >> 40);
        bytes[3] = (byte)(input >> 32);
        bytes[4] = (byte)(input >> 24);
        bytes[5] = (byte)(input >> 16);
        bytes[6] = (byte)(input >> 8);
        bytes[7] = (byte)input;
    }
}
