<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Security.php';
require_once __DIR__ . '/../src/Database.php';

use App\Database;
use App\Security;
use App\UserRepository;

Security::configureSessionCookie(!empty($_SERVER['HTTPS']));
session_start();

$pdo = Database::createPdo('sqlite:' . __DIR__ . '/../panel_demo.sqlite');
Database::initSchema($pdo);
$repo = new UserRepository($pdo);
$csrf = Security::generateCsrfToken($_SESSION);
$currentUser = $_SESSION['user'] ?? null;
?>
<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <title>PHP 8 Güvenli Panel Şablonu</title>
</head>
<body>
  <h1>PHP 8 + PDO Güvenli Yönetim Paneli</h1>
  <?php if ($currentUser): ?>
    <p>Hoş geldin, <strong><?= Security::e((string) $currentUser['full_name']) ?></strong> (Rol: <?= Security::e((string) $currentUser['role']) ?>)</p>
  <?php else: ?>
    <p>Giriş yapmak için <a href="login.php">Giriş Sayfasına</a> gidin. (CSRF Jetonu: <code><?= Security::e($csrf) ?></code>)</p>
  <?php endif; ?>
</body>
</html>
