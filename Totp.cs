namespace simpleauthenticator;

/// <summary>
/// Implements TOTP tokens generation according to RFC 6238: https://www.rfc-editor.org/rfc/rfc6238.
/// </summary>
public static class Totp
{
    public const int DefaultTimeStepInSeconds = 30;

    public const int DefaultTokenLength = 6;

    public const HmacAlgorithm DefaultHmacAlgorithm = HmacAlgorithm.Sha1;

    public static TotpToken Generate(
        ReadOnlySpan<byte> secretKey,
        int? tokenLength = null,
        int? timeStepInSeconds = null,
        HmacAlgorithm? hmacAlgorithm = null,
        TimeProvider? timeProvider = null)
    {
        return Generate(
            secretKey,
            tokenLength,
            currentTime: null,
            timeStepInSeconds,
            hmacAlgorithm,
            timeProvider);
    }

    public static TotpToken Generate(
        ReadOnlySpan<byte> secretKey,
        int? tokenLength,
        DateTimeOffset? currentTime,
        int? timeStepInSeconds = null,
        HmacAlgorithm? hmacAlgorithm = null,
        TimeProvider? timeProvider = null)
    {
        DateTimeOffset currentTimeInUtc =
            currentTime == null ? (timeProvider ?? TimeProvider.System).GetUtcNow() : currentTime.Value.ToUniversalTime();
        var timeSinceUnixEpoch = currentTimeInUtc - DateTime.UnixEpoch;

        return Generate(
            secretKey,
            tokenLength ?? DefaultTokenLength,
            timeSinceUnixEpoch,
            timeStepInSeconds ?? DefaultTimeStepInSeconds,
            hmacAlgorithm ?? DefaultHmacAlgorithm);
    }

    public static TotpToken Generate(
        ReadOnlySpan<byte> secretKey,
        int tokenLength,
        TimeSpan timeSinceUnixEpoch,
        int timeStepInSeconds,
        HmacAlgorithm hmacAlgorithm)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(timeSinceUnixEpoch, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeStepInSeconds, 0);

        var timeSteps = (long)Math.Floor(timeSinceUnixEpoch.TotalSeconds / timeStepInSeconds);
        var timeStepRemaining = (int)Math.Floor(timeSinceUnixEpoch.TotalSeconds % timeStepInSeconds);

        var hotpToken = Hotp.Generate(secretKey, timeSteps, tokenLength, hmacAlgorithm);
        var lifeTime = TimeSpan.FromSeconds(timeStepInSeconds - timeStepRemaining);

        return new TotpToken(hotpToken.Value, hotpToken.Length, lifeTime);
    }
}
