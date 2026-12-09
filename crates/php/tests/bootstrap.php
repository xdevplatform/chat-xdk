<?php

declare(strict_types=1);

$vendorAutoload = dirname(__DIR__) . '/vendor/autoload.php';
if (!defined('CHAT_XDK_STANDALONE_TEST_RUNNER') && is_file($vendorAutoload)) {
    require_once $vendorAutoload;
} else {
    spl_autoload_register(static function (string $class): void {
        $prefixes = [
            'XDevPlatform\\ChatXdk\\Tests\\' => __DIR__ . '/',
            'XDevPlatform\\ChatXdk\\' => dirname(__DIR__) . '/src/',
        ];
        foreach ($prefixes as $prefix => $dir) {
            if (str_starts_with($class, $prefix)) {
                $rel = str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
                $file = $dir . $rel;
                if (is_file($file)) {
                    require_once $file;
                    return;
                }
            }
        }
    });
}

// Keep unit tests offline by default so creating a Chat never hits the public network.
\XDevPlatform\ChatXdk\Internal\FeatureFetch::setDefaultEndpoint('http://127.0.0.1:1/unreachable');
