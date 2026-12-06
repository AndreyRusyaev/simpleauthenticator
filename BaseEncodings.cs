namespace simpleauthenticator;

internal static class BaseEncodings
{
    private static readonly Dictionary<char, int> Base32Alphabet = BuildAlphabetLookupTable("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", true);
    private static readonly Dictionary<char, int> Base64Alphabet = BuildAlphabetLookupTable("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");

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

            if (!Base32Alphabet.TryGetValue(ch, out int alphabetIndex))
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

            if (!Base64Alphabet.TryGetValue(ch, out int charIndex))
            {
                throw new FormatException(
                    $"Illegal character at position {inputIndex}: '{ch}' (code: {string.Format("0x{0:x4}", (int)ch)}).");
            }

            buffer <<= 6;
            buffer |= charIndex & 63;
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

    private static Dictionary<char, int> BuildAlphabetLookupTable(string alphabet, bool caseInsensitive = false)
    {
        var dict = new Dictionary<char, int>(alphabet.Length);
        for (int index = 0; index < alphabet.Length; index += 1)
        {
            dict.Add(alphabet[index], index);

            if (caseInsensitive)
            {
                dict.TryAdd(char.ToUpperInvariant(alphabet[index]), index);
                dict.TryAdd(char.ToLowerInvariant(alphabet[index]), index);
            }
        }
        return dict;
    }
}
