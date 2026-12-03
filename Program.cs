using simpleauthenticator;

RootCommand rootCommand = new("Generates one time passwords (HOTP and TOTP tokens).")
{
    CreateTotpCommand(),
    CreateHotpCommand()
};

return rootCommand.Parse(args).Invoke();

Command CreateTotpCommand()
{
    Option<string?> secretKeyInBase32Option = new("--secretkey-base32", "--secretkey", "-s")
    {
        Description = "Base32 encoded secret key (whitespaces allowed). Example: 'A5YS 2UP6 K4UF 46GD'."
    };

    Option<string?> secretKeyInBase64Option = new("--secretkey-base64", "--secretkey64", "-s64")
    {
        Description = "Base64 encoded secret key (whitespaces allowed, '=' can be omitted). Example: 'B3Et Uf5X KF54 ww=='."
    };

    Option<int?> tokenLengthOption = new("--token-length", "-l")
    {
        Description = "Token length. Default: 6."
    };

    Option<HmacAlgorithm?> hmacAlgorithmOption = new("--hmac", "-m")
    {
        Description = "HMAC algorithm to use. Default: Sha1. Allowed values: Sha1, Sha2_256, Sha2_512, Sha3_256, Sha3_512."
    };

    var command = new Command("totp", "Generates time based one time password (TOTP token, RFC 6238).")
    {
        secretKeyInBase32Option,
        secretKeyInBase64Option,
        tokenLengthOption,
        hmacAlgorithmOption
    };

    command.Validators.Add(
        commandResult =>
        {
            bool hasSecretKeyInBase32 = commandResult.GetResult(secretKeyInBase32Option) is not null;
            bool hasSecretKeyInBase64 = commandResult.GetResult(secretKeyInBase64Option) is not null;

            if (!hasSecretKeyInBase32 && !hasSecretKeyInBase64)
            {
                commandResult.AddError($"Option '{secretKeyInBase32Option.Name}' or '{secretKeyInBase64Option.Name}' must be specified.");
            }

            if (hasSecretKeyInBase32 && hasSecretKeyInBase64)
            {
                commandResult.AddError($"Options '{secretKeyInBase32Option.Name}' and '{secretKeyInBase64Option.Name}' cannot be used together.");
            }
        });

    command.SetAction(
        parseResult =>
        {
            return GenerateTotp(
                parseResult.GetValue(secretKeyInBase32Option),
                parseResult.GetValue(secretKeyInBase64Option),
                parseResult.GetValue(tokenLengthOption),
                parseResult.GetValue(hmacAlgorithmOption));
        });

    return command;
}

Command CreateHotpCommand()
{
    Option<string?> secretKeyInBase32Option = new("--secretkey-base32", "--secretkey", "-s")
    {
        Description = "Base32 encoded secret key (whitespaces allowed). Example: 'A5YS 2UP6 K4UF 46GD'."
    };

    Option<string?> secretKeyInBase64Option = new("--secretkey-base64", "--secretkey64", "-s64")
    {
        Description = "Base64 encoded secret key (whitespaces allowed, '=' can be omitted). Example: 'B3Et Uf5X KF54 ww=='."
    };

    Option<long> counterOption = new("--counter", "-c")
    {
        Description = @"8-byte counter value, the moving factor.  This counter MUST be synchronized between the HOTP generator (client) and the HOTP validator (server).",
        Required = true
    };

    Option<int?> tokenLengthOption = new("--token-length", "-l")
    {
        Description = "Token length. Default: 6."
    };

    Option<HmacAlgorithm?> hmacAlgorithmOption = new("--hmac", "-m")
    {
        Description = "HMAC algorithm to use. Default: Sha1. Allowed values: Sha1, Sha2_256, Sha2_512, Sha3_256, Sha3_512."
    };

    var command = new Command("hotp", "Generates hmac based one time password (HOTP token, RFC 4226).")
    {
        secretKeyInBase32Option,
        secretKeyInBase64Option,
        counterOption,
        tokenLengthOption,
        hmacAlgorithmOption
    };

    command.Validators.Add(
        commandResult =>
        {
            bool hasSecretKeyInBase32 = commandResult.GetResult(secretKeyInBase32Option) is not null;
            bool hasSecretKeyInBase64 = commandResult.GetResult(secretKeyInBase64Option) is not null;

            if (!hasSecretKeyInBase32 && !hasSecretKeyInBase64)
            {
                commandResult.AddError($"Option '{secretKeyInBase32Option.Name}' or '{secretKeyInBase64Option.Name}' must be specified.");
            }

            if (hasSecretKeyInBase32 && hasSecretKeyInBase64)
            {
                commandResult.AddError($"Options '{secretKeyInBase32Option.Name}' and '{secretKeyInBase64Option.Name}' cannot be used together.");
            }
        });

    command.SetAction(
        parseResult =>
        {
            return GenerateHotp(
                parseResult.GetValue(secretKeyInBase32Option),
                parseResult.GetValue(secretKeyInBase64Option),
                parseResult.GetRequiredValue(counterOption),
                parseResult.GetValue(tokenLengthOption),
                parseResult.GetValue(hmacAlgorithmOption));
        });

    return command;
}

byte[] DecodeSecretKey(string? base32EncodedSecretKey, string? base64EncodedSecretKey)
{
    byte[] secretKey;

    if (base32EncodedSecretKey != null)
    {
        try
        {
            secretKey =
                BaseEncodings.FromBase32String(base32EncodedSecretKey);
        }
        catch (Exception ex)
        {
            throw new Exception("Base32 encoded secret key invalid", ex);
        }
    }
    else if (base64EncodedSecretKey != null)
    {
        try
        {
            secretKey =
                BaseEncodings.FromBase64String(base64EncodedSecretKey);
        }
        catch (Exception ex)
        {
            throw new Exception("Base64 encoded secret key invalid", ex);
        }
    }
    else
    {
        throw new ArgumentException("Base32 or Base64 encoded key should be specified");
    }

    return secretKey;
}

int GenerateTotp(
    string? base32EncodedSecretKey,
    string? base64EncodedSecretKey,
    int? tokenLength,
    HmacAlgorithm? hmacAlgorithm)
{
    byte[] secretKey;
    try
    {
        secretKey = DecodeSecretKey(base32EncodedSecretKey, base64EncodedSecretKey);
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Failed to decode secret key. Reason: {ex.Message}.");
        return (int)ExitCodes.Failed;
    }

    int actualTokenLength = tokenLength ?? 6;
    var actualHmacAlgorithm = hmacAlgorithm ?? HmacAlgorithm.Sha1;
    try
    {
        var token = Totp.Generate(secretKey, actualTokenLength, actualHmacAlgorithm);

        Console.WriteLine(
            "Token: {0} (valid for {1} {2}).",
            token.Value.ToString("d" + actualTokenLength.ToString(), CultureInfo.InvariantCulture),
            token.LifeTime.TotalSeconds,
            token.LifeTime.TotalSeconds > 1 ? "seconds" : "second");
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Failed to generate Totp token. Reason: {ex.Message}.");
        return (int)ExitCodes.Failed;
    }

    return (int)ExitCodes.Success;
}

int GenerateHotp(
    string? base32EncodedSecretKey,
    string? base64EncodedSecretKey,
    long counter,
    int? tokenLength,
    HmacAlgorithm? hmacAlgorithm)
{
    byte[] secretKey;
    try
    {
        secretKey = DecodeSecretKey(base32EncodedSecretKey, base64EncodedSecretKey);
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Failed to decode secret key. Reason: {ex.Message}.");
        return (int)ExitCodes.Failed;
    }

    int actualTokenLength = tokenLength ?? 6;
    var actualHmacAlgorithm = hmacAlgorithm ?? HmacAlgorithm.Sha1;

    try
    {
        var token = Hotp.Generate(secretKey, counter, actualTokenLength, actualHmacAlgorithm);

        Console.WriteLine(
            "Token: {0}.",
            token.Value.ToString("d" + actualTokenLength.ToString(), CultureInfo.InvariantCulture));
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Failed to generate Hotp token. Reason: {ex.Message}.");
        return (int)ExitCodes.Failed;
    }

    return (int)ExitCodes.Success;
}
