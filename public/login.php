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
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!Security::verifyCsrfToken($_SESSION, $_POST['_csrf'] ?? null)) {
        http_response_code(403);
        $error = 'Geçersiz CSRF doğrulaması.';
    } else {
        $user = $repo->authenticate((string) ($_POST['username'] ?? ''), (string) ($_POST['password'] ?? ''));
        if ($user === null) {
            $error = 'Kullanıcı adı veya şifre hatalı ya da hesap onay bekliyor.';
        } else {
            session_regenerate_id(true);
            $_SESSION['user'] = $user;
            header('Location: index.php');
            exit;
        }
    }
}

$csrf = Security::generateCsrfToken($_SESSION);
?>
<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <title>Giriş — PHP 8 Güvenli Panel</title>
</head>
<body>
  <h1>Panel Girişi</h1>
  <?php if ($error !== ''): ?>
    <p style="color: #b91c1c;"><?= Security::e($error) ?></p>
  <?php endif; ?>
  <form method="post">
    <input type="hidden" name="_csrf" value="<?= Security::e($csrf) ?>">
    <label>Kullanıcı Adı: <input type="text" name="username" required></label><br>
    <label>Şifre: <input type="password" name="password" required></label><br>
    <button type="submit">Giriş Yap</button>
  </form>
</body>
</html>
