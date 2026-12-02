<?php

declare(strict_types=1);

namespace App;

final class Security
{
    private const ALLOWED_UPLOAD_EXTENSIONS = ['pdf', 'doc', 'docx', 'jpg', 'jpeg', 'png', 'zip'];

    public static function e(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function hashPassword(string $password): string
    {
        if (strlen($password) < 8) {
            throw new \InvalidArgumentException('Şifre en az 8 karakter olmalıdır.');
        }

        return password_hash($password, PASSWORD_BCRYPT);
    }

    public static function verifyPassword(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    public static function generateCsrfToken(array &$session): string
    {
        if (empty($session['_csrf_token'])) {
            $session['_csrf_token'] = bin2hex(random_bytes(32));
        }

        return (string) $session['_csrf_token'];
    }

    public static function verifyCsrfToken(array $session, ?string $submittedToken): bool
    {
        if (empty($session['_csrf_token']) || $submittedToken === null || $submittedToken === '') {
            return false;
        }

        return hash_equals((string) $session['_csrf_token'], $submittedToken);
    }

    public static function validateUploadExtension(string $filename, int $sizeBytes, int $maxBytes = 20_971_520): bool
    {
        if ($sizeBytes <= 0 || $sizeBytes > $maxBytes) {
            return false;
        }

        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        return in_array($ext, self::ALLOWED_UPLOAD_EXTENSIONS, true);
    }

    public static function configureSessionCookie(bool $isHttps): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            session_set_cookie_params([
                'lifetime' => 0,
                'path' => '/',
                'secure' => $isHttps,
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        }
    }
}
