<?php

declare(strict_types=1);

namespace App;

use PDO;

final class Database
{
    public static function createPdo(string $dsn, ?string $username = null, ?string $password = null): PDO
    {
        $pdo = new PDO($dsn, $username, $password, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);

        return $pdo;
    }

    public static function initSchema(PDO $pdo): void
    {
        $driver = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        $autoInc = $driver === 'mysql' ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';

        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS users (
                id {$autoInc},
                role VARCHAR(20) NOT NULL,
                full_name VARCHAR(120) NOT NULL,
                email VARCHAR(160) NOT NULL UNIQUE,
                username VARCHAR(80) UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'pending',
                kvkk_accepted_at VARCHAR(40) NOT NULL,
                consent_ip VARCHAR(64) NOT NULL,
                created_at VARCHAR(40) NOT NULL
            )"
        );

        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS audit_logs (
                id {$autoInc},
                actor_id INTEGER NULL,
                action VARCHAR(80) NOT NULL,
                detail VARCHAR(255) NOT NULL,
                created_at VARCHAR(40) NOT NULL
            )"
        );
    }
}

final class UserRepository
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    public function registerCandidate(
        string $fullName,
        string $email,
        string $consentIp,
        bool $kvkkAccepted
    ): int {
        if (!$kvkkAccepted) {
            throw new \InvalidArgumentException('KVKK aydınlatma metni onayı zorunludur.');
        }

        $now = gmdate('c');
        $placeholderHash = password_hash(bin2hex(random_bytes(16)), PASSWORD_BCRYPT);

        $stmt = $this->pdo->prepare(
            'INSERT INTO users (role, full_name, email, username, password_hash, status, kvkk_accepted_at, consent_ip, created_at)
             VALUES (:role, :full_name, :email, NULL, :password_hash, :status, :kvkk_accepted_at, :consent_ip, :created_at)'
        );
        $stmt->execute([
            ':role' => 'candidate',
            ':full_name' => trim($fullName),
            ':email' => strtolower(trim($email)),
            ':password_hash' => $placeholderHash,
            ':status' => 'pending',
            ':kvkk_accepted_at' => $now,
            ':consent_ip' => $consentIp,
            ':created_at' => $now,
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    public function approveCandidate(int $userId, string $username, string $plainPassword): void
    {
        $hash = Security::hashPassword($plainPassword);
        $stmt = $this->pdo->prepare(
            "UPDATE users SET username = :username, password_hash = :hash, status = 'active' WHERE id = :id"
        );
        $stmt->execute([
            ':username' => strtolower(trim($username)),
            ':hash' => $hash,
            ':id' => $userId,
        ]);

        $this->log($userId, 'candidate_approved', "Approved username={$username}");
    }

    public function createAdmin(string $fullName, string $email, string $username, string $plainPassword): int
    {
        $now = gmdate('c');
        $stmt = $this->pdo->prepare(
            "INSERT INTO users (role, full_name, email, username, password_hash, status, kvkk_accepted_at, consent_ip, created_at)
             VALUES ('admin', :full_name, :email, :username, :hash, 'active', :now, '127.0.0.1', :now2)"
        );
        $stmt->execute([
            ':full_name' => trim($fullName),
            ':email' => strtolower(trim($email)),
            ':username' => strtolower(trim($username)),
            ':hash' => Security::hashPassword($plainPassword),
            ':now' => $now,
            ':now2' => $now,
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    public function authenticate(string $username, string $plainPassword): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, role, full_name, email, username, password_hash, status FROM users WHERE username = :username LIMIT 1'
        );
        $stmt->execute([':username' => strtolower(trim($username))]);
        $user = $stmt->fetch();

        if (!$user || $user['status'] !== 'active') {
            return null;
        }

        if (!Security::verifyPassword($plainPassword, (string) $user['password_hash'])) {
            return null;
        }

        unset($user['password_hash']);
        return $user;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listByStatus(string $status): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, role, full_name, email, username, status, kvkk_accepted_at, consent_ip FROM users WHERE status = :status ORDER BY id DESC'
        );
        $stmt->execute([':status' => $status]);
        return $stmt->fetchAll();
    }

    public static function requireRole(?array $user, string $expectedRole): void
    {
        if ($user === null || ($user['role'] ?? '') !== $expectedRole) {
            throw new \RuntimeException('Bu işlem için yetkiniz bulunmamaktadır.');
        }
    }

    private function log(?int $actorId, string $action, string $detail): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO audit_logs (actor_id, action, detail, created_at) VALUES (:actor_id, :action, :detail, :created_at)'
        );
        $stmt->execute([
            ':actor_id' => $actorId,
            ':action' => $action,
            ':detail' => $detail,
            ':created_at' => gmdate('c'),
        ]);
    }
}
