<?php

declare(strict_types=1);

namespace App;

use PDO;

/**
 * PDO-backed sliding-window login attempt limiter for brute-force mitigation.
 */
final class RateLimiter
{
    public function __construct(
        private readonly PDO $pdo,
        private readonly int $maxAttempts = 5,
        private readonly int $windowSeconds = 300
    ) {
    }

    public static function initTable(PDO $pdo): void
    {
        $driver = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        $autoInc = $driver === 'mysql' ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS login_attempts (
                id {$autoInc},
                attempt_key VARCHAR(160) NOT NULL,
                attempted_at INTEGER NOT NULL
            )"
        );
    }

    public function isAllowed(string $key, ?int $now = null): bool
    {
        $now ??= time();
        $cutoff = $now - $this->windowSeconds;

        $stmt = $this->pdo->prepare(
            'SELECT COUNT(*) FROM login_attempts WHERE attempt_key = :k AND attempted_at >= :cutoff'
        );
        $stmt->execute([':k' => $key, ':cutoff' => $cutoff]);
        return ((int) $stmt->fetchColumn()) < $this->maxAttempts;
    }

    public function recordFailure(string $key, ?int $now = null): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO login_attempts (attempt_key, attempted_at) VALUES (:k, :ts)'
        );
        $stmt->execute([':k' => $key, ':ts' => $now ?? time()]);
    }

    public function clear(string $key): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM login_attempts WHERE attempt_key = :k');
        $stmt->execute([':k' => $key]);
    }
}
