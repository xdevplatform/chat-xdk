<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

/**
 * Local ephemeral HTTP server for feature-switch tests (runs in a background
 * PHP CLI process via `php -S 127.0.0.1:<port>` with file-backed control state).
 */
final class FeatureServer
{
    private readonly string $tmpDir;
    private readonly string $stateFile;
    private readonly string $logFile;
    /** @var resource */
    private mixed $proc;
    public readonly string $endpoint;

    public function __construct(int $status = 200, string $body = '{"features":{"v1_send":false}}', int $delayMs = 0)
    {
        $this->tmpDir = sys_get_temp_dir() . '/chat_xdk_fsvr_' . getmypid() . '_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0700, true);
        $this->stateFile = $this->tmpDir . '/state.json';
        $this->logFile = $this->tmpDir . '/queries.jsonl';
        touch($this->logFile);

        $this->set($status, $body, $delayMs);

        $routerFile = $this->tmpDir . '/router.php';
        $stateEsc = var_export($this->stateFile, true);
        $logEsc = var_export($this->logFile, true);
        file_put_contents($routerFile, <<<PHP
<?php
\$uri = \$_SERVER['REQUEST_URI'] ?? '/';
if (\$uri === '/__health') {
    http_response_code(200);
    echo 'ok';
    return true;
}
\$q = \$_SERVER['QUERY_STRING'] ?? '';
file_put_contents({$logEsc}, json_encode(['query' => \$q, 'uri' => \$uri]) . "\\n", FILE_APPEND | LOCK_EX);
\$state = json_decode((string) file_get_contents({$stateEsc}), true) ?: ['status' => 200, 'body' => '{}', 'delay_ms' => 0];
if (!empty(\$state['delay_ms'])) {
    usleep((int) \$state['delay_ms'] * 1000);
}
http_response_code((int) \$state['status']);
header('Content-Type: application/json');
echo (string) \$state['body'];
return true;
PHP);

        // Pick an ephemeral free TCP port.
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if (!is_resource($sock)) {
            throw new \RuntimeException("Failed to allocate port: {$errstr}");
        }
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        $port = (int) substr($name, strrpos($name, ':') + 1);

        $cmd = sprintf('%s -S 127.0.0.1:%d %s', escapeshellarg(\PHP_BINARY), $port, escapeshellarg($routerFile));
        $desc = [
            0 => ['pipe', 'r'],
            1 => ['file', '/dev/null', 'w'],
            2 => ['file', '/dev/null', 'w'],
        ];
        $proc = proc_open($cmd, $desc, $pipes);
        if (!is_resource($proc)) {
            throw new \RuntimeException('Failed to start local PHP feature server');
        }
        fclose($pipes[0]);
        $this->proc = $proc;
        $this->endpoint = "http://127.0.0.1:{$port}/2/chat/features";

        $deadline = microtime(true) + 5.0;
        while (microtime(true) < $deadline) {
            $ok = @file_get_contents("http://127.0.0.1:{$port}/__health");
            if ($ok === 'ok') {
                return;
            }
            usleep(20_000);
        }
        $this->close();
        throw new \RuntimeException('Timed out waiting for local PHP feature server');
    }

    public function set(int $status, string $body, int $delayMs = 0): void
    {
        $tmp = $this->stateFile . '.tmp';
        file_put_contents($tmp, json_encode([
            'status' => $status,
            'body' => $body,
            'delay_ms' => $delayMs,
        ], \JSON_THROW_ON_ERROR));
        rename($tmp, $this->stateFile);
    }

    /**
     * @return list<string>
     */
    public function queries(): array
    {
        $raw = @file_get_contents($this->logFile);
        if (!is_string($raw) || trim($raw) === '') {
            return [];
        }
        $out = [];
        foreach (explode("\n", trim($raw)) as $line) {
            $row = json_decode($line, true);
            if (is_array($row)) {
                $out[] = (string) ($row['query'] ?? '');
            }
        }
        return $out;
    }

    public function close(): void
    {
        if (is_resource($this->proc)) {
            @proc_terminate($this->proc);
            @proc_close($this->proc);
        }
        foreach (glob($this->tmpDir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->tmpDir);
    }
}
