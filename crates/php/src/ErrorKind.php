<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

enum ErrorKind: string
{
    case InvalidInput = 'invalid_input';
    case InvalidState = 'invalid_state';
    case Parse = 'parse';
    case Decryption = 'decryption';
    case Verification = 'verification';
    case InvalidPin = 'invalid_pin';
    case Juicebox = 'juicebox';
    case Internal = 'internal';
}
