<?php

declare(strict_types=1);

require __DIR__ . '/../src/config.php';
require __DIR__ . '/../src/lib/Metrics.php';

use App\Config;
use App\Lib\Metrics;

header('Content-Type: text/plain; version=0.0.4');

// соберём счётчики атак из БД (total)
$all = Metrics::all();

// Подготовим соединение для выборки по временным окнам
$pdo = Config::pdo();

// Убедимся, что таблица metrics_history существует (для оконных метрик)
$pdo->exec("
    CREATE TABLE IF NOT EXISTS metrics_history (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(100) NOT NULL,
        value INT NOT NULL DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_name_created_at (name, created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
");

// Считаем количество атак за последние 1 и 5 минут по каждому типу
// данные берём из таблицы metrics_history, которую заполняет Metrics::increment().

// helper для выборки сумм за заданный интервал
function loadWindowedMetrics(\PDO $pdo, string $intervalSql): array
{
    $stmt = $pdo->prepare("
        SELECT name, COALESCE(SUM(value), 0) AS value
        FROM metrics_history
        WHERE created_at >= (NOW() - $intervalSql)
        GROUP BY name
    ");
    $stmt->execute();

    $result = [];
    while ($row = $stmt->fetch(\PDO::FETCH_ASSOC)) {
        $result[$row['name']] = (int)$row['value'];
    }
    return $result;
}

$last1m = loadWindowedMetrics($pdo, "INTERVAL 1 MINUTE");
$last5m = loadWindowedMetrics($pdo, "INTERVAL 5 MINUTE");

// приблизительная метрика загрузки CPU nginx:
// внутри контейнера php мы не видим процесс nginx напрямую,
// поэтому используем системный load average как приближение.
$load = sys_getloadavg();
$load1 = $load[0] ?? 0.0;

echo "# HELP sqli_attacks_total Количество обнаруженных попыток SQL-инъекций.\n";
echo "# TYPE sqli_attacks_total counter\n";
echo 'sqli_attacks_total ' . ($all['sqli_attacks_total'] ?? 0) . "\n\n";

echo "# HELP sqli_attacks_1m Количество обнаруженных попыток SQL-инъекций за последнюю минуту.\n";
echo "# TYPE sqli_attacks_1m gauge\n";
echo 'sqli_attacks_1m ' . ($last1m[Metrics::SQLI_ATTACKS] ?? 0) . "\n\n";

echo "# HELP sqli_attacks_5m Количество обнаруженных попыток SQL-инъекций за последние 5 минут.\n";
echo "# TYPE sqli_attacks_5m gauge\n";
echo 'sqli_attacks_5m ' . ($last5m[Metrics::SQLI_ATTACKS] ?? 0) . "\n\n";

echo "# HELP xss_attacks_total Количество обнаруженных попыток XSS.\n";
echo "# TYPE xss_attacks_total counter\n";
echo 'xss_attacks_total ' . ($all['xss_attacks_total'] ?? 0) . "\n\n";

echo "# HELP xss_attacks_1m Количество обнаруженных попыток XSS за последнюю минуту.\n";
echo "# TYPE xss_attacks_1m gauge\n";
echo 'xss_attacks_1m ' . ($last1m[Metrics::XSS_ATTACKS] ?? 0) . "\n\n";

echo "# HELP xss_attacks_5m Количество обнаруженных попыток XSS за последние 5 минут.\n";
echo "# TYPE xss_attacks_5m gauge\n";
echo 'xss_attacks_5m ' . ($last5m[Metrics::XSS_ATTACKS] ?? 0) . "\n\n";

echo "# HELP command_attacks_total Количество обнаруженных попыток командных инъекций.\n";
echo "# TYPE command_attacks_total counter\n";
echo 'command_attacks_total ' . ($all['command_attacks_total'] ?? 0) . "\n\n";

echo "# HELP command_attacks_1m Количество обнаруженных попыток командных инъекций за последнюю минуту.\n";
echo "# TYPE command_attacks_1m gauge\n";
echo 'command_attacks_1m ' . ($last1m[Metrics::COMMAND_ATTACKS] ?? 0) . "\n\n";

echo "# HELP command_attacks_5m Количество обнаруженных попыток командных инъекций за последние 5 минут.\n";
echo "# TYPE command_attacks_5m gauge\n";
echo 'command_attacks_5m ' . ($last5m[Metrics::COMMAND_ATTACKS] ?? 0) . "\n\n";

echo "# HELP nginx_cpu_load_1m Приближённая загрузка CPU веб-сервера nginx (1-минутный load average).\n";
echo "# TYPE nginx_cpu_load_1m gauge\n";
echo 'nginx_cpu_load_1m ' . $load1 . "\n";

