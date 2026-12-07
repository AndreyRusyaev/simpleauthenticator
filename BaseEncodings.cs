namespace simpleauthenticator;

internal static class BaseEncodings
{
    private static ReadOnlySpan<sbyte> Base32EncodingTable =>
    [
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, 26, 27, 28, 29, 30, 31, -1, -1, -1, -1, -1, -1, -1, -1, // '2'..'7'
        -1,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, // 'A'..'O'
        15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1, // 'P'..'Z'
        -1,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, // 'a'..'o'
        15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1  // 'p'..'z'
    ];

    private static ReadOnlySpan<sbyte> Base64EncodingTable =>
    [
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63, // '+', '/'
        52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1, // '0'..'9'
        -1,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, // 'A'..'O'
        15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1, // 'P'..'Z'
        -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, // 'a'..'o'
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1  // 'p'..'z'
    ];

    /// <summary>
    /// Implement base32 encoding with default alphabet.
    /// Defined by RFC4648 (https://datatracker.ietf.org/doc/html/rfc4648).
    /// Input is tolerant of character case and allows space characters anywhere (' ', '\r', '\n', '\t') and
    /// does not require padding symbols ('='). Extra padding is ignored.
    /// E.g. 'NVSXG43BM5SQ====', 'NVSX G43B M5SQ==' and 'nvsx G43B m5sq' are all considered valid and equivalent inputs.
    /// </summary>
    /// <param name="input"></param>
    /// <returns></returns>
    /// <exception cref="FormatException"></exception>
    public static byte[] FromBase32String(string input)
    {
        ArgumentNullException.ThrowIfNull(input);

        int filteredLength = 0;
        bool paddingStarted = false;
        for (var inputIndex = 0; inputIndex < input.Length; inputIndex += 1)
        {
            char ch = input[inputIndex];

            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
            {
                // Skip all whitespaces, line separators
                continue;
            }

            if (ch == '=')
            {
                paddingStarted = true;

                // Skip trailing padding
                continue;
            }

            if (paddingStarted)
            {
                throw new FormatException(
                    $"Illegal character after padding at position {inputIndex}: '{ch}' (code: {string.Format("0x{0:x4}", (int)ch)}).");
            }

            filteredLength += 1;
        }

        if (filteredLength == 0)
        {
            return [];
        }

        if (filteredLength % 8 == 1 || filteredLength % 8 == 3 || filteredLength % 8 == 6)
        {
            throw new FormatException(
                $"Filtered input has unexpected length for base32 encoding: {filteredLength}.");
        }

        var destination = new byte[filteredLength * 5 / 8];
        var destinationIndex = 0;

        var buffer = 0;
        var bitsLeft = 0;
        for (var inputIndex = 0; inputIndex < input.Length; inputIndex += 1)
        {
            char ch = input[inputIndex];

            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '=')
            {
                // Skip all whitespaces, line separators and padding symbols
                continue;
            }

            var alphabetIndex = DecodeBase32Char(ch);
            if (alphabetIndex == -1)
            {
                throw new FormatException(
                    $"Illegal character at position {inputIndex}: '{ch}' (code: {string.Format("0x{0:x4}", (int)ch)}).");
            }

            buffer <<= 5;
            buffer |= alphabetIndex & 31;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                destination[destinationIndex] = (byte)(buffer >> (bitsLeft - 8));
                destinationIndex += 1;
                bitsLeft -= 8;
            }
        }

        return destination;
    }

    /// <summary>
    /// Implement base64 encoding with default alphabet.
    /// Defined by RFC4648 (https://datatracker.ietf.org/doc/html/rfc4648).
    /// Input allows space characters anywhere (' ', '\r', '\n', '\t') and
    /// does not require padding symbols ('='). Extra padding is ignored.
    /// E.g. 'AAAAAAAA=' and 'AAAA AAAA' are all considered valid and equivalent inputs.
    /// </summary>
    /// <param name="input"></param>
    /// <returns></returns>
    /// <exception cref="FormatException"></exception>
    public static byte[] FromBase64String(string input)
    {
        ArgumentNullException.ThrowIfNull(input);

        int filteredLength = 0;
        bool paddingStarted = false;
        for (var inputIndex = 0; inputIndex < input.Length; inputIndex += 1)
        {
            char ch = input[inputIndex];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
            {
                // Skip all whitespaces and line separators
                continue;
            }

            if (ch == '=')
            {
                paddingStarted = true;

                // Skip trailing padding
                continue;
            }

            if (paddingStarted)
            {
                throw new FormatException(
                    $"Illegal character after padding at position {inputIndex}: '{ch}' (code: {string.Format("0x{0:x4}", (int)ch)}).");
            }

            filteredLength += 1;
        }

        if (filteredLength == 0)
        {
            return [];
        }

        if (filteredLength % 4 == 1)
        {
            throw new FormatException(
                $"Filtered input has unexpected length for base64 encoding: {filteredLength}.");
        }

        var destination = new byte[filteredLength * 6 / 8];
        var destinationIndex = 0;

        var buffer = 0;
        var bitsLeft = 0;
        for (var inputIndex = 0; inputIndex < input.Length; inputIndex += 1)
        {
            char ch = input[inputIndex];

            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '=')
            {
                // Skip all whitespaces, line separators and padding symbols
                continue;
            }

            var alphabetIndex = DecodeBase64Char(ch);
            if (alphabetIndex == -1)
            {
                throw new FormatException(
                    $"Illegal character at position {inputIndex}: '{ch}' (code: {string.Format("0x{0:x4}", (int)ch)}).");
            }

            buffer <<= 6;
            buffer |= alphabetIndex & 63;
            bitsLeft += 6;
            if (bitsLeft >= 8)
            {
                destination[destinationIndex] = (byte)(buffer >> (bitsLeft - 8));
                destinationIndex += 1;
                bitsLeft -= 8;
            }
        }

        return destination;
    }

    private static int DecodeBase32Char(char ch) => ch < 128 ? Base32EncodingTable[ch] : -1;

    private static int DecodeBase64Char(char ch) => ch < 128 ? Base64EncodingTable[ch] : -1;
}
