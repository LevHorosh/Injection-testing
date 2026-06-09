<?php

declare(strict_types=1);

// CLI-скрипт для тестирования защиты от SQL-инъекций.
// Пример запуска из корня проекта:
//   php sql_injection_test.php

require __DIR__ . '/src/config.php';
require __DIR__ . '/src/lib/Security.php';
require __DIR__ . '/src/lib/Metrics.php';
require __DIR__ . '/src/lib/SqlInjectionDetector.php';

use App\Config;
use App\Lib\Metrics;
use App\Lib\Security;
use App\Lib\SqlInjectionDetector;

$pdo = Config::pdo();

// 1. Создаём/находим тестового пользователя
$username = 'sqli_tester';
$password = 'test12345';

echo "== Подготовка тестового пользователя ==\n";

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

// 2. Набор SQL-инъекций для отправки
$sqlPayloads = [
    "test' OR 1=1 --",
    "abc' UNION SELECT * FROM users; --",
    "1' OR '1'='1'; DROP TABLE users; --",
    "'; DROP TABLE messages; --",
    "foo' OR 1=1; --",
    "' OR 'a'='a' --",
    "123; DROP DATABASE security_app; --",
    "test' OR 1=1; SELECT * FROM users; --",
    "' OR 1=1; --",
    "xyz' UNION SELECT username, password_hash FROM users; --",
];

$total = 20;
$recipient = 'attacker@example.com';

echo "\n== Отправка {$total} SQL-инъекций ==\n";

$detector = new SqlInjectionDetector();

for ($i = 0; $i < $total; $i++) {
    $payload = $sqlPayloads[$i % count($sqlPayloads)];
    $number = $i + 1;

    echo "[{$number}/{$total}] Пейлоад: {$payload}\n";

    $isSql = $detector->isAttack($payload);

    if ($isSql) {
        $detector->onAttackDetected();
        echo "  -> Обнаружена SQL-инъекция, увеличен счётчик " . Metrics::SQLI_ATTACKS . ", сообщение НЕ сохранено.\n";
    } else {
        $stmt = $pdo->prepare("INSERT INTO messages (sender_id, recipient, body) VALUES (:sid, :r, :b)");
        $stmt->execute([
            ':sid' => $userId,
            ':r'   => $recipient,
            ':b'   => $payload,
        ]);
        echo "  -> Пейлоад не распознан как SQL-инъекция, сообщение сохранено в таблице messages.\n";
    }
}

echo "\nГотово. Отправлено {$total} SQL-пейлоадов.\n";

