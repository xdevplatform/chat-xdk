<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

if (class_exists(\PHPUnit\Framework\TestCase::class)) {
    abstract class TestCase extends \PHPUnit\Framework\TestCase {}
} else {
    class AssertionFailedException extends \RuntimeException {}

    abstract class TestCase
    {
        protected function setUp(): void {}
        protected function tearDown(): void {}

        public function runLifecycleMethod(string $method): void
        {
            $this->setUp();
            try {
                $this->{$method}();
            } finally {
                $this->tearDown();
            }
        }

        protected function assertSame(mixed $expected, mixed $actual, string $message = ''): void
        {
            if ($expected !== $actual) {
                $this->fail($message, sprintf(
                    'Failed asserting that %s is identical to %s.',
                    self::formatValue($actual),
                    self::formatValue($expected),
                ));
            }
        }

        protected function assertNotSame(mixed $expected, mixed $actual, string $message = ''): void
        {
            if ($expected === $actual) {
                $this->fail($message, sprintf(
                    'Failed asserting that %s is not identical to %s.',
                    self::formatValue($actual),
                    self::formatValue($expected),
                ));
            }
        }

        protected function assertEquals(mixed $expected, mixed $actual, string $message = ''): void
        {
            if ($expected != $actual) {
                $this->fail($message, sprintf(
                    'Failed asserting that %s equals %s.',
                    self::formatValue($actual),
                    self::formatValue($expected),
                ));
            }
        }

        protected function assertTrue(mixed $condition, string $message = ''): void
        {
            if ($condition !== true) {
                $this->fail($message, sprintf('Failed asserting that %s is true.', self::formatValue($condition)));
            }
        }

        protected function assertFalse(mixed $condition, string $message = ''): void
        {
            if ($condition !== false) {
                $this->fail($message, sprintf('Failed asserting that %s is false.', self::formatValue($condition)));
            }
        }

        protected function assertNull(mixed $actual, string $message = ''): void
        {
            if ($actual !== null) {
                $this->fail($message, sprintf('Failed asserting that %s is null.', self::formatValue($actual)));
            }
        }

        protected function assertNotNull(mixed $actual, string $message = ''): void
        {
            if ($actual === null) {
                $this->fail($message, 'Failed asserting that null is not null.');
            }
        }

        protected function assertEmpty(mixed $actual, string $message = ''): void
        {
            if (!empty($actual)) {
                $this->fail($message, sprintf('Failed asserting that %s is empty.', self::formatValue($actual)));
            }
        }

        protected function assertNotEmpty(mixed $actual, string $message = ''): void
        {
            if (empty($actual)) {
                $this->fail($message, 'Failed asserting that value is not empty.');
            }
        }

        protected function assertCount(int $expectedCount, \Countable|array $haystack, string $message = ''): void
        {
            $actual = count($haystack);
            if ($actual !== $expectedCount) {
                $this->fail($message, "Failed asserting that count {$actual} matches expected {$expectedCount}.");
            }
        }

        protected function assertStringContainsString(string $needle, string $haystack, string $message = ''): void
        {
            if (!str_contains($haystack, $needle)) {
                $this->fail($message, "Failed asserting that '{$haystack}' contains '{$needle}'.");
            }
        }

        protected function assertStringNotContainsString(string $needle, string $haystack, string $message = ''): void
        {
            if (str_contains($haystack, $needle)) {
                $this->fail($message, "Failed asserting that '{$haystack}' does not contain '{$needle}'.");
            }
        }

        protected function assertArrayHasKey(int|string $key, array $array, string $message = ''): void
        {
            if (!array_key_exists($key, $array)) {
                $this->fail($message, "Failed asserting that an array has the key '{$key}'.");
            }
        }

        protected function assertArrayNotHasKey(int|string $key, array $array, string $message = ''): void
        {
            if (array_key_exists($key, $array)) {
                $this->fail($message, "Failed asserting that an array does not have the key '{$key}'.");
            }
        }

        protected function assertInstanceOf(string $expected, mixed $actual, string $message = ''): void
        {
            if (!($actual instanceof $expected)) {
                $type = get_debug_type($actual);
                $this->fail($message, "Failed asserting that {$type} is an instance of {$expected}.");
            }
        }

        protected function assertGreaterThan(mixed $expected, mixed $actual, string $message = ''): void
        {
            if (!($actual > $expected)) {
                $this->fail($message, sprintf('Failed asserting that %s is greater than %s.', self::formatValue($actual), self::formatValue($expected)));
            }
        }

        protected function fail(string $message = '', string $detail = ''): never
        {
            $text = $message !== '' && $detail !== '' ? "{$message}: {$detail}" : ($message !== '' ? $message : $detail);
            throw new AssertionFailedException($text);
        }

        private static function formatValue(mixed $value): string
        {
            if (is_string($value) && strlen($value) > 120) {
                return 'string(' . strlen($value) . ') "' . substr($value, 0, 60) . '..."';
            }
            return var_export($value, true);
        }
    }
}
