<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

class ChatXdkException extends \RuntimeException
{
    public readonly ErrorKind $kind;
    public readonly ?int $guessesRemaining;

    public function __construct(
        string $message,
        ErrorKind $kind = ErrorKind::Internal,
        ?int $guessesRemaining = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
        $this->kind = $kind;
        $this->guessesRemaining = $guessesRemaining;
    }

    public function getKind(): ErrorKind
    {
        return $this->kind;
    }

    public function getGuessesRemaining(): ?int
    {
        return $this->guessesRemaining;
    }

    public static function fromDocument(string $document): self
    {
        try {
            $parsed = json_decode($document, true, 512, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return new self($document, ErrorKind::Internal);
        }

        if (!is_array($parsed)) {
            return new self($document, ErrorKind::Internal);
        }

        $kindStr = isset($parsed['kind']) && is_string($parsed['kind']) ? $parsed['kind'] : 'internal';
        $message = isset($parsed['message']) && is_string($parsed['message']) ? $parsed['message'] : $document;
        $guesses = isset($parsed['guesses_remaining']) && is_int($parsed['guesses_remaining'])
            ? $parsed['guesses_remaining']
            : null;

        $kind = ErrorKind::tryFrom($kindStr) ?? ErrorKind::Internal;

        return match ($kind) {
            ErrorKind::InvalidInput => new InvalidInputException($message, $kind, $guesses),
            ErrorKind::InvalidState => new InvalidStateException($message, $kind, $guesses),
            ErrorKind::Parse => new ParseException($message, $kind, $guesses),
            ErrorKind::Decryption => new DecryptionException($message, $kind, $guesses),
            ErrorKind::Verification => new VerificationException($message, $kind, $guesses),
            ErrorKind::InvalidPin => new InvalidPinException($message, $kind, $guesses),
            ErrorKind::Juicebox => new JuiceboxException($message, $kind, $guesses),
            ErrorKind::Internal => new self($message, $kind, $guesses),
        };
    }
}
