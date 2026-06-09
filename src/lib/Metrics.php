<?php

declare(strict_types=1);

namespace App\Lib;

use App\Config;
use PDO;

class Metrics
{
    public const SQLI_ATTACKS = 'sqli_attacks_total';
    public const XSS_ATTACKS = 'xss_attacks_total';
    public const COMMAND_ATTACKS = 'command_attacks_total';

    public static function increment(string $name, int $delta = 1): void
    {
        $pdo = Config::pdo();

        // Обновляем агрегированное значение
        $pdo->prepare("
            INSERT INTO metrics (name, value) VALUES (:n, :v)
            ON DUPLICATE KEY UPDATE value = value + VALUES(value)
        ")->execute([':n' => $name, ':v' => $delta]);

        // Логируем событие в историю, чтобы можно было считать значения за 1 и 5 минут
        // Таблица создаётся лениво при первом вызове.
        static $historyInitialized = false;
        if (!$historyInitialized) {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS metrics_history (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    name VARCHAR(100) NOT NULL,
                    value INT NOT NULL DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_name_created_at (name, created_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            ");
            $historyInitialized = true;
        }

        $stmt = $pdo->prepare("
            INSERT INTO metrics_history (name, value)
            VALUES (:n, :v)
        ");
        $stmt->execute([':n' => $name, ':v' => $delta]);
    }

    public static function all(): array
    {
        $pdo = Config::pdo();
        $stmt = $pdo->query("SELECT name, value FROM metrics");
        $result = [];
        while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
            $result[$row['name']] = (int)$row['value'];
        }
        return $result;
    }
}

