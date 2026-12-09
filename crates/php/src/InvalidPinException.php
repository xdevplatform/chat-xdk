<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

class InvalidPinException extends ChatXdkException
{
    public function __construct(
        string $message,
        ErrorKind $kind = ErrorKind::InvalidPin,
        ?int $guessesRemaining = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $kind, $guessesRemaining, $previous);
    }
}
