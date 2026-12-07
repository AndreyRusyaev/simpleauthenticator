namespace simpleauthenticator;

public readonly struct TotpToken(int tokenValue, int tokenLength, DateTimeOffset timestamp, TimeSpan remainingTime)
{
    public int Value { get; } = tokenValue;

    public int Length { get; } = tokenLength;

    public DateTimeOffset Timestamp { get; } = timestamp;

    public TimeSpan RemainingTime { get; } = remainingTime;

    public DateTimeOffset ValidUntil => Timestamp + RemainingTime;

    public string FormattedValue => Value.ToString($"d{Length}", CultureInfo.InvariantCulture);
}