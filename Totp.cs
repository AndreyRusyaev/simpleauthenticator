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
        int? timeStepInSeconds = null,
        int? tokenLength = null,
        HmacAlgorithm? hmacAlgorithm = null)
    {
        return Generate(
            secretKey,
            timeStepInSeconds ?? DefaultTimeStepInSeconds,
            tokenLength ?? DefaultTokenLength,
            hmacAlgorithm ?? DefaultHmacAlgorithm);
    }

    public static TotpToken Generate(
        byte[] secretKey,
        int timeStepInSeconds = DefaultTimeStepInSeconds,
        int tokenLength = DefaultTokenLength,
        HmacAlgorithm hmacAlgorithm = DefaultHmacAlgorithm)
    {
        return Generate(
            secretKey,
            DateTimeOffset.UtcNow - DateTimeOffset.UnixEpoch,
            timeStepInSeconds,
            tokenLength,
            hmacAlgorithm);
    }

    public static TotpToken Generate(
        byte[] secretKey,
        DateTimeOffset initialDateTime,
        int timeStepInSeconds = DefaultTimeStepInSeconds,
        int tokenLength = DefaultTokenLength,
        HmacAlgorithm hmacAlgorithm = DefaultHmacAlgorithm)
    {
        return Generate(
            secretKey,
            initialDateTime.ToUniversalTime() - DateTimeOffset.UnixEpoch,
            timeStepInSeconds,
            tokenLength,
            hmacAlgorithm);
    }

    public static TotpToken Generate(
        byte[] secretKey,
        TimeSpan currentTime,
        int timeStepInSeconds = DefaultTimeStepInSeconds,
        int tokenLength = DefaultTokenLength,
        HmacAlgorithm hmacAlgorithm = DefaultHmacAlgorithm)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeStepInSeconds, 0);

        var timeSteps = (long)Math.Floor(currentTime.TotalSeconds / timeStepInSeconds);
        var timeStepRemaining = (int)Math.Floor(currentTime.TotalSeconds % timeStepInSeconds);

        var hotpToken = Hotp.Generate(secretKey, timeSteps, tokenLength, hmacAlgorithm);
        var lifeTime = TimeSpan.FromSeconds(timeStepInSeconds - timeStepRemaining);

        return new TotpToken(hotpToken.Value, hotpToken.Length, lifeTime);
    }
}
