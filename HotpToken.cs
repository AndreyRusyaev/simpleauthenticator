namespace simpleauthenticator;

public readonly struct HotpToken(int tokenValue, int tokenLength)
{
    public int Value { get; } = tokenValue;

    public int Length { get; } = tokenLength;

    public string FormattedValue => Value.ToString("d" + Length.ToString(), CultureInfo.InvariantCulture);
}