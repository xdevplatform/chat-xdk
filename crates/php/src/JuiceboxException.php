<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

class JuiceboxException extends ChatXdkException
{
    public function __construct(
        string $message,
        ErrorKind $kind = ErrorKind::Juicebox,
        ?int $guessesRemaining = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $kind, $guessesRemaining, $previous);
    }
}
