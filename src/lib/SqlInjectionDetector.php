<?php

declare(strict_types=1);

namespace App\Lib;

/**
 * Микросервис обнаружения SQL-инъекций.
 * Отвечает за:
 *  - проверку текста на наличие SQLi
 *  - регистрацию факта обнаружения через метрики
 */
class SqlInjectionDetector
{
    /**
     * Только проверка: является ли текст SQL-инъекцией.
     */
    public function isAttackSQL(string $text): bool
    {
        return Security::detectSqlInjection($text);
    }

    /**
     * Действие при обнаружении: инкрементирует счётчик SQLi.
     */
    public function onAttackDetected(int $delta = 1): void
    {
        Metrics::increment(Metrics::SQLI_ATTACKS, $delta);
    }
}

