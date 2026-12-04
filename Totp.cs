namespace simpleauthenticator;

/// <summary>
/// Implements TOTP tokens generation according RFC6238: https://www.rfc-editor.org/rfc/rfc6238.
/// </summary>
public sealed class Totp
{
    public const int DefaultTimeStepInSeconds = 30;

    public const int DefaultTokenLength = 6;

    public const HmacAlgorithm DefaultHmacAlgorithm = HmacAlgorithm.Sha1;

    public static TotpToken Generate(
        byte[] secretKey,
        int? tokenLength = null,
        int? timeStepInSeconds = null,
        HmacAlgorithm? hmacAlgorithm = null)
    {
        return Generate(
            secretKey,
            tokenLength,
            initialDateTime: null,
            timeStepInSeconds,
            hmacAlgorithm);
    }

    public static TotpToken Generate(
        byte[] secretKey,
        int? tokenLength = null,
        DateTimeOffset? initialDateTime = null,
        int? timeStepInSeconds = null,
        HmacAlgorithm? hmacAlgorithm = null)
    {
        return Generate(
            secretKey,
            tokenLength ?? DefaultTokenLength,
            initialDateTime ?? DateTime.UtcNow,
            timeStepInSeconds ?? DefaultTimeStepInSeconds,
            hmacAlgorithm ?? DefaultHmacAlgorithm);
    }

    public static TotpToken Generate(
        byte[] secretKey,
        int? tokenLength = null,
        TimeSpan? currentTime = null,
        int? timeStepInSeconds = null,
        HmacAlgorithm? hmacAlgorithm = null)
    {
        return Generate(
            secretKey,
            tokenLength ?? DefaultTokenLength,
            currentTime ?? DateTimeOffset.UtcNow - DateTimeOffset.UnixEpoch,
            timeStepInSeconds ?? DefaultTimeStepInSeconds,
            hmacAlgorithm ?? DefaultHmacAlgorithm);
    }

    public static TotpToken Generate(
        byte[] secretKey,
        int tokenLength,
        int timeStepInSeconds,
        HmacAlgorithm hmacAlgorithm)
    {
        return Generate(
            secretKey,
            tokenLength,
            DateTimeOffset.UtcNow - DateTimeOffset.UnixEpoch,
            timeStepInSeconds,
            hmacAlgorithm);
    }

    public static TotpToken Generate(
        byte[] secretKey,
        int tokenLength,
        DateTimeOffset initialDateTime,
        int timeStepInSeconds,
        HmacAlgorithm hmacAlgorithm)
    {
        return Generate(
            secretKey,
            tokenLength,
            initialDateTime.ToUniversalTime() - DateTimeOffset.UnixEpoch,
            timeStepInSeconds,
            hmacAlgorithm);
    }

    public static TotpToken Generate(
        byte[] secretKey,
        int tokenLength,
        TimeSpan currentTime,
        int timeStepInSeconds,
        HmacAlgorithm hmacAlgorithm)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(currentTime, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeStepInSeconds, 0);

        var timeSteps = (long)Math.Floor(currentTime.TotalSeconds / timeStepInSeconds);
        var timeStepRemaining = (int)Math.Floor(currentTime.TotalSeconds % timeStepInSeconds);

        var hotpToken = Hotp.Generate(secretKey, timeSteps, tokenLength, hmacAlgorithm);
        var lifeTime = TimeSpan.FromSeconds(timeStepInSeconds - timeStepRemaining);

        return new TotpToken(hotpToken.Value, hotpToken.Length, lifeTime);
    }
}
