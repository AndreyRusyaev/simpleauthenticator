namespace simpleauthenticator;

internal static class SecretKeys
{
    private static readonly Option<string?> SecretKeyInBase32Option = new("--secretkey-base32", "--secretkey", "-s32", "-s")
    {
        Description = "Base32 encoded secret key (whitespaces allowed). Example: 'A5YS 2UP6 K4UF 46GD'."
    };

    private static readonly Option<string?> SecretKeyInBase64Option = new("--secretkey-base64", "--secretkey64", "-s64")
    {
        Description = "Base64 encoded secret key (whitespaces allowed, trailing '=' can be omitted). Example: 'B3Et Uf5X KF54 ww=='."
    };

    public static void AddSecretKeyOptions(Command command)
    {
        command.Options.Add(SecretKeyInBase32Option);
        command.Options.Add(SecretKeyInBase64Option);

        command.Validators.Add(
            commandResult =>
            {
                bool hasSecretKeyInBase32 = commandResult.GetResult(SecretKeyInBase32Option) is not null;
                bool hasSecretKeyInBase64 = commandResult.GetResult(SecretKeyInBase64Option) is not null;

                if (!hasSecretKeyInBase32 && !hasSecretKeyInBase64)
                {
                    commandResult.AddError(Messages.ErrorOneOfSecretKeyOptionsMustBeSpecified);
                }
                else if (hasSecretKeyInBase32 && hasSecretKeyInBase64)
                {
                    commandResult.AddError(Messages.ErrorSecretKeysOptionsMutuallyExclusive);
                }
                else if (hasSecretKeyInBase32 && string.IsNullOrWhiteSpace(commandResult.GetValue(SecretKeyInBase32Option)))
                {
                    commandResult.AddError(Messages.ErrorEmptySecretKeyInBase32);
                }
                else if (hasSecretKeyInBase64 && string.IsNullOrWhiteSpace(commandResult.GetValue(SecretKeyInBase64Option)))
                {
                    commandResult.AddError(Messages.ErrorEmptySecretKeyInBase64);
                }
            });
    }

    public static DecodeSecretKeyResult DecodeSecretKey(ParseResult parseResult)
    {
        var base32EncodedSecretKey = parseResult.GetValue(SecretKeyInBase32Option);
        var base64EncodedSecretKey = parseResult.GetValue(SecretKeyInBase64Option);

        byte[] secretKey;

        if (base32EncodedSecretKey != null)
        {
            try
            {
                secretKey =
                    BaseEncodings.FromBase32String(base32EncodedSecretKey);

                return DecodeSecretKeyResult.Success(secretKey);
            }
            catch (Exception ex)
            {
                return DecodeSecretKeyResult.Fail(Messages.ErrorBase32EncodedKeyInvalid, ex);
            }
        }
        else if (base64EncodedSecretKey != null)
        {
            try
            {
                secretKey =
                    BaseEncodings.FromBase64String(base64EncodedSecretKey);

                return DecodeSecretKeyResult.Success(secretKey);
            }
            catch (Exception ex)
            {
                return DecodeSecretKeyResult.Fail(Messages.ErrorBase64EncodedKeyInvalid, ex);
            }
        }
        else
        {
            throw new InvalidOperationException(
                $"Option '{SecretKeyInBase32Option.Name}' or '{SecretKeyInBase64Option.Name}' must be specified.");
        }
    }

    public record DecodeSecretKeyResult(byte[]? SecretKey, bool IsSuccess, string? FailureMessage, Exception? FailureException)
    {
        public static DecodeSecretKeyResult Success(byte[] secretKey)
        {
            return new DecodeSecretKeyResult(secretKey, true, null, null);
        }

        public static DecodeSecretKeyResult Fail(string message, Exception exception)
        {
            return new DecodeSecretKeyResult(null, false, message, exception);
        }
    }

    public static class Messages
    {
        public static string ErrorOneOfSecretKeyOptionsMustBeSpecified =>
            $"Option '{SecretKeyInBase32Option.Name}' or '{SecretKeyInBase64Option.Name}' must be specified.";

        public static string ErrorSecretKeysOptionsMutuallyExclusive =>
            $"Options '{SecretKeyInBase32Option.Name}' and '{SecretKeyInBase64Option.Name}' cannot be used together.";

        public static string ErrorEmptySecretKeyInBase32 =>
            $"Option '{SecretKeyInBase32Option.Name}' must not be empty or contain only whitespaces.";

        public static string ErrorEmptySecretKeyInBase64 =>
            $"Option '{SecretKeyInBase64Option.Name}' must not be empty or contain only whitespaces.";

        public static string ErrorBase32EncodedKeyInvalid => "Base32 encoded secret key invalid";

        public static string ErrorBase64EncodedKeyInvalid => "Base64 encoded secret key invalid";
    }
}