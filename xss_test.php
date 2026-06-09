<?php

declare(strict_types=1);

// CLI-скрипт для тестирования защиты от XSS.
// Пример запуска из корня проекта:
//   docker compose exec php php /var/www/html/xss_test.php

require __DIR__ . '/src/config.php';
require __DIR__ . '/src/lib/Security.php';
require __DIR__ . '/src/lib/Metrics.php';
require __DIR__ . '/src/lib/XssDetector.php';

use App\Config;
use App\Lib\Metrics;
use App\Lib\Security;
use App\Lib\XssDetector;

$pdo = Config::pdo();

// 1. Создаём/находим тестового пользователя
$username = 'xss_tester';
$password = 'test12345';

echo "== Подготовка тестового пользователя для XSS ==\n";

$stmt = $pdo->prepare("SELECT id, password_hash FROM users WHERE username = :u");
$stmt->execute([':u' => $username]);
$user = $stmt->fetch();

if (!$user) {
    $hash = password_hash($password, PASSWORD_DEFAULT);
    $ins = $pdo->prepare("INSERT INTO users (username, password_hash) VALUES (:u, :p)");
    $ins->execute([':u' => $username, ':p' => $hash]);
    $userId = (int)$pdo->lastInsertId();
    echo "Создан пользователь '{$username}' с паролем '{$password}'.\n";
} else {
    $userId = (int)$user['id'];
    if (password_verify($password, $user['password_hash'])) {
        echo "Успешная авторизация пользователя '{$username}' (пароль корректен).\n";
    } else {
        echo "Пользователь '{$username}' уже существует, но пароль другой. Используем существующий аккаунт (id={$userId}).\n";
    }
}

// 2. Набор XSS-пейлоадов
$xssPayloads = [
    "<script>alert(1)</script>",
    "<img src=x onerror='alert(2)'>",
    "<svg onload=\"alert('xss')\"></svg>",
    "<a href=\"javascript:alert('XSS')\">click</a>",
    "<body onload=alert('xss1')>",
    "<div onclick=\"javascript:alert('xss2')\">X</div>",
    "<iframe src=\"javascript:alert('xss3')\"></iframe>",
    "<object data=\"javascript:alert('xss4')\"></object>",
    "<img src=1 onerror=alert('xss5')>",
    "<svg><script>alert('xss6')</script></svg>",
];

$total = 30;
$recipient = 'attacker@example.com';

echo "\n== Отправка {$total} XSS-пейлоадов ==\n";

$detector = new XssDetector();

for ($i = 0; $i < $total; $i++) {
    $payload = $xssPayloads[$i % count($xssPayloads)];
    $number = $i + 1;

    echo "[{$number}/{$total}] Пейлоад: {$payload}\n";

    $isXss = $detector->isAttack($payload);

    if ($isXss) {
        $detector->onAttackDetected();
        echo "  -> Обнаружена XSS-атака, увеличен счётчик " . Metrics::XSS_ATTACKS . ", сообщение НЕ сохранено.\n";
    } else {
        $stmt = $pdo->prepare("INSERT INTO messages (sender_id, recipient, body) VALUES (:sid, :r, :b)");
        $stmt->execute([
            ':sid' => $userId,
            ':r'   => $recipient,
            ':b'   => $payload,
        ]);
        echo "  -> Пейлоад не распознан как XSS, сообщение сохранено в таблице messages.\n";
    }
}

echo "\nГотово. Отправлено {$total} XSS-пейлоадов.\n";

