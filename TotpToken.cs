namespace simpleauthenticator;

public readonly struct TotpToken(int tokenValue, int tokenLength, TimeSpan lifeTime)
{
    public int Value { get; } = tokenValue;

    public int Length { get; } = tokenLength;

    public TimeSpan LifeTime { get; } = lifeTime;

    public string FormattedValue => Value.ToString("d" + Length.ToString(), CultureInfo.InvariantCulture);
}