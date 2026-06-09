<?php

declare(strict_types=1);

namespace App\Lib;

/**
 * Микросервис обнаружения XSS-атак.
 * Отвечает за:
 *  - проверку текста на наличие XSS
 *  - санитизацию текста
 *  - регистрацию факта обнаружения через метрики
 */
class XssDetector
{
    /**
     * Только проверка: является ли текст XSS-атакой.
     */
    public function isAttackXSS(string $text): bool
    {
        return Security::detectXss($text);
    }

    /**
     * Санитизирует потенциально опасный текст.
     */
    public function sanitize(string $text): string
    {
        return Security::sanitizeXss($text);
    }

    /**
     * Действие при обнаружении: инкрементирует счётчик XSS-атак.
     */
    public function onAttackDetected(int $delta = 1): void
    {
        Metrics::increment(Metrics::XSS_ATTACKS, $delta);
    }
}

