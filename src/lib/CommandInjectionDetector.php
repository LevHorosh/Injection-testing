<?php

declare(strict_types=1);

namespace App\Lib;

/**
 * Микросервис обнаружения командных инъекций.
 * Отвечает за:
 *  - проверку текста на наличие командной инъекции
 *  - регистрацию факта обнаружения через метрики
 */
class CommandInjectionDetector
{
    /**
     * Только проверка: является ли текст командной инъекцией.
     */
    public function isAttackCommand(string $text): bool
    {
        return Security::detectCommandInjection($text);
    }

    /**
     * Действие при обнаружении: инкрементирует счётчик командных атак.
     */
    public function onAttackDetected(int $delta = 1): void
    {
        Metrics::increment(Metrics::COMMAND_ATTACKS, $delta);
    }
}

