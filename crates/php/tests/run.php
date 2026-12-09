<?php

declare(strict_types=1);

define('CHAT_XDK_STANDALONE_TEST_RUNNER', true);
require_once __DIR__ . '/bootstrap.php';

use XDevPlatform\ChatXdk\Tests\TestCase;

$testFiles = glob(__DIR__ . '/*Test.php') ?: [];
sort($testFiles);

$passed = 0;
$failed = 0;
$failures = [];

foreach ($testFiles as $file) {
    require_once $file;
    $class = 'XDevPlatform\\ChatXdk\\Tests\\' . basename($file, '.php');
    if (!class_exists($class)) {
        continue;
    }
    $ref = new \ReflectionClass($class);
    if ($ref->isAbstract() || !$ref->isSubclassOf(TestCase::class)) {
        continue;
    }
    foreach ($ref->getMethods(\ReflectionMethod::IS_PUBLIC) as $method) {
        if (!str_starts_with($method->getName(), 'test')) {
            continue;
        }
        $instance = $ref->newInstance();
        try {
            if (method_exists($instance, 'runLifecycleMethod')) {
                $instance->runLifecycleMethod($method->getName());
            } else {
                $instance->{$method->getName()}();
            }
            $passed++;
        } catch (\Throwable $e) {
            $failed++;
            $failures[] = sprintf(
                "%s::%s\n  %s: %s\n  at %s:%d",
                $class,
                $method->getName(),
                get_class($e),
                $e->getMessage(),
                $e->getFile(),
                $e->getLine(),
            );
        }
    }
}

fwrite(STDOUT, "PHP test suite: {$passed} passed, {$failed} failed\n");
if ($failed > 0) {
    foreach ($failures as $failure) {
        fwrite(STDERR, "\nFAIL {$failure}\n");
    }
    exit(1);
}
