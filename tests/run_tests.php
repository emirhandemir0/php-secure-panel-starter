<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Security.php';
require_once __DIR__ . '/../src/Database.php';
require_once __DIR__ . '/../src/RateLimiter.php';

use App\Database;
use App\RateLimiter;
use App\Security;
use App\UserRepository;

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) {
        fwrite(STDERR, "FAIL: {$message}\n");
        exit(1);
    }
}

// 1. XSS HTML Escape
$escaped = Security::e('<script>alert("xss")</script>');
assertTrue(!str_contains($escaped, '<script>'), 'HTML escaping failed');

// 2. CSRF Generation & Verification
$session = [];
$token = Security::generateCsrfToken($session);
assertTrue(strlen($token) === 64, 'CSRF token length unexpected');
assertTrue(Security::verifyCsrfToken($session, $token), 'Valid CSRF rejected');
assertTrue(!Security::verifyCsrfToken($session, 'tampered'), 'Tampered CSRF accepted');

// 3. Bcrypt Hash & Verify
$hash = Security::hashPassword('GucluSifre123!');
assertTrue(Security::verifyPassword('GucluSifre123!', $hash), 'Password verification failed');
assertTrue(!Security::verifyPassword('YanlisSifre', $hash), 'Wrong password accepted');

// 4. Upload Whitelist Guard
assertTrue(Security::validateUploadExtension('odev.pdf', 1024), 'Valid PDF upload rejected');
assertTrue(!Security::validateUploadExtension('shell.php', 512), 'Dangerous PHP upload accepted');
assertTrue(!Security::validateUploadExtension('huge.pdf', 30_000_000), 'Oversized file accepted');

// 5. PDO SQLite Candidate Lifecycle & Role Guard
$pdo = Database::createPdo('sqlite::memory:');
Database::initSchema($pdo);
$repo = new UserRepository($pdo);

$kvkkRejected = false;
try {
    $repo->registerCandidate('Test Aday', 'test@example.com', '10.0.0.1', false);
} catch (\InvalidArgumentException) {
    $kvkkRejected = true;
}
assertTrue($kvkkRejected, 'Registration without KVKK consent must throw');

$candidateId = $repo->registerCandidate('Emre Aktaş', 'emre@example.com', '192.168.1.50', true);
assertTrue($candidateId > 0, 'Candidate ID must be positive');
assertTrue(count($repo->listByStatus('pending')) === 1, 'Pending list count mismatch');

// Pending candidate cannot log in before approval
assertTrue($repo->authenticate('emreaktas', 'Deneme123!') === null, 'Pending candidate must not authenticate');

// Approve and authenticate
$repo->approveCandidate($candidateId, 'emreaktas', 'Deneme123!');
assertTrue(count($repo->listByStatus('active')) === 1, 'Active list count mismatch');
$loggedIn = $repo->authenticate('emreaktas', 'Deneme123!');
assertTrue($loggedIn !== null && $loggedIn['role'] === 'candidate', 'Approved candidate authentication failed');
assertTrue($repo->authenticate('emreaktas', 'WrongPass!') === null, 'Wrong password must fail');

// Role guard check
$roleBlocked = false;
try {
    UserRepository::requireRole($loggedIn, 'admin');
} catch (\RuntimeException) {
    $roleBlocked = true;
}
assertTrue($roleBlocked, 'Candidate must be blocked from admin-only action');

$adminId = $repo->createAdmin('Tutor Yöneticisi', 'admin@example.com', 'admin', 'AdminPass123!');
assertTrue($adminId > 0, 'Admin creation failed');
$adminUser = $repo->authenticate('admin', 'AdminPass123!');
UserRepository::requireRole($adminUser, 'admin');

// 6. RateLimiter sliding-window guard
RateLimiter::initTable($pdo);
$limiter = new RateLimiter($pdo, 3, 60);
$baseTs = 1_700_000_000;
assertTrue($limiter->isAllowed('192.168.1.10', $baseTs), 'Fresh IP should be allowed');
$limiter->recordFailure('192.168.1.10', $baseTs);
$limiter->recordFailure('192.168.1.10', $baseTs + 10);
$limiter->recordFailure('192.168.1.10', $baseTs + 20);
assertTrue(!$limiter->isAllowed('192.168.1.10', $baseTs + 30), 'Blocked IP after 3 failures');
assertTrue($limiter->isAllowed('192.168.1.10', $baseTs + 90), 'Window expiration should allow again');
$limiter->clear('192.168.1.10');

echo "ALL_PHP_TESTS_PASSED (7/7 assertions)\n";
