namespace simpleauthenticator;

/// <summary>
/// Implements HOTP tokens generation according RFC4226: https://www.rfc-editor.org/rfc/rfc4226.
/// </summary>
public static class Hotp
{
    public const int DefaultTokenLength = 6;

    public const HmacAlgorithm DefaultHmacAlgorithm = HmacAlgorithm.Sha1;

    public static HotpToken Generate(
        byte[] secretKey,
        long counter,
        int? tokenLength = null,
        HmacAlgorithm? hmacAlgorithm = null)
    {
        var counterBytes = ToBigEndianBytes(counter);

        return Generate(secretKey, counterBytes, tokenLength ?? DefaultTokenLength, hmacAlgorithm ?? DefaultHmacAlgorithm);
    }

    public static HotpToken Generate(
        byte[] secretKey,
        long counter,
        int tokenLength = DefaultTokenLength,
        HmacAlgorithm hmacAlgorithm = DefaultHmacAlgorithm)
    {
        var counterBytes = ToBigEndianBytes(counter);

        return Generate(secretKey, counterBytes, tokenLength, hmacAlgorithm);
    }

    public static HotpToken Generate(
        byte[] secretKey,
        byte[] counterBytes,
        int tokenLength = DefaultTokenLength,
        HmacAlgorithm hmacAlgorithm = DefaultHmacAlgorithm)
    {
        if (counterBytes.Length > 8)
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

    private static byte[] GenerateDigest(byte[] key, byte[] data, HmacAlgorithm hmacAlgorithm)
    {
        using var keyedHashAlgorithm = CreateKeyedHashAlgorithm(hmacAlgorithm, key);
        return keyedHashAlgorithm.ComputeHash(data);
    }

    private static KeyedHashAlgorithm CreateKeyedHashAlgorithm(HmacAlgorithm hmacAlgorithm, byte[] key)
    {
        KeyedHashAlgorithm keyedHashAlgorithm;
        switch (hmacAlgorithm)
        {
            case HmacAlgorithm.Sha1:
                keyedHashAlgorithm = new HMACSHA1(key);
                break;
            case HmacAlgorithm.Sha2_256:
                keyedHashAlgorithm = new HMACSHA256(key);
                break;
            case HmacAlgorithm.Sha2_512:
                keyedHashAlgorithm = new HMACSHA512(key);
                break;
            case HmacAlgorithm.Sha3_256:
                keyedHashAlgorithm = new HMACSHA3_256(key);
                break;
            case HmacAlgorithm.Sha3_512:
                keyedHashAlgorithm = new HMACSHA3_512(key);
                break;
            default:
                throw new InvalidOperationException($"Algorithm '{hmacAlgorithm}' is not supported.");
        }

        return keyedHashAlgorithm;
    }

    private static uint Truncate(byte[] digest, int tokenLength)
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

    private static byte[] ToBigEndianBytes(long input)
    {
        var bytes = new byte[8];
        bytes[0] = (byte)(input >> 56);
        bytes[1] = (byte)(input >> 48);
        bytes[2] = (byte)(input >> 40);
        bytes[3] = (byte)(input >> 32);
        bytes[4] = (byte)(input >> 24);
        bytes[5] = (byte)(input >> 16);
        bytes[6] = (byte)(input >> 8);
        bytes[7] = (byte)input;
        return bytes;
    }
}
