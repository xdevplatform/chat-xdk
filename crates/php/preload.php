<?php

declare(strict_types=1);

/**
 * OPcache preload entry point for PHP-FPM / web servers running with
 * `ffi.enable=preload` (the PHP default).
 *
 * Configure in php.ini:
 *   opcache.enable=1
 *   opcache.preload=/path/to/vendor/xdevplatform/chat-xdk/crates/php/preload.php
 *   opcache.preload_user=www-data
 *
 * Or require this file from your application's existing preload script.
 */

$autoloadCandidates = [
    __DIR__ . '/../../../../autoload.php',
    __DIR__ . '/../../vendor/autoload.php',
    __DIR__ . '/../../autoload.php',
    __DIR__ . '/vendor/autoload.php',
];

$loaded = false;
foreach ($autoloadCandidates as $candidate) {
    if (is_file($candidate)) {
        require_once $candidate;
        $loaded = true;
        break;
    }
}

if (!$loaded) {
    require_once __DIR__ . '/src/ErrorKind.php';
    require_once __DIR__ . '/src/ChatXdkException.php';
    require_once __DIR__ . '/src/Internal/NativeLoader.php';
}

\XDevPlatform\ChatXdk\Internal\NativeLoader::preload();
