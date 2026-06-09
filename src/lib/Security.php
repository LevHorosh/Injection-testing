<?php

declare(strict_types=1);

namespace App\Lib;

class Security
{
    /**
     * Детектирует SQL-инъекции с учётом обфускации и вариаций.
     */
    public static function detectSqlInjection(string $text): bool
    {
        // Нормализация пробелов и комментариев для более точного поиска
        $normalized = preg_replace('/\s+/', ' ', $text);
        $normalized = preg_replace('/\/\*.*?\*\//', '', $normalized); // удаляем многострочные комментарии

        $patterns = [
            // Основные ключевые слова
            '/\b(UNION(\s+ALL)?\s+SELECT)\b/i',
            '/\bSELECT\b.*?\bFROM\b/i',
            '/\bINSERT\s+INTO\b/i',
            '/\bUPDATE\b.*?\bSET\b/i',
            '/\bDELETE\s+FROM\b/i',
            '/\bDROP\s+(TABLE|DATABASE)\b/i',
            '/\bALTER\s+TABLE\b/i',
            '/\bTRUNCATE\s+TABLE\b/i',
            '/\bEXEC(UTE)?\b/i',
            '/\bINFORMATION_SCHEMA\b/i',
            '/\bHAVING\b/i',
            '/\bGROUP\s+BY\b/i',
            '/\bORDER\s+BY\b/i',
            '/\bLIMIT\b.*?\d+/i',
            '/\bPROCEDURE\s+ANALYSE\b/i',
            '/\bINTO\s+(OUTFILE|DUMPFILE)\b/i',

            // Функции и переменные
            '/\b(USER|DATABASE|VERSION|CURRENT_USER|SYSTEM_USER|SESSION_USER)\s*\(/i',
            '/\b(LOAD_FILE|BENCHMARK|SLEEP)\s*\(/i',
            '/\bCAST\s*\(/i',
            '/\bCONVERT\s*\(/i',

            // Операторы и сравнения
            '/\bOR\b.*?=.*?\bOR\b/i',
            '/\bAND\b.*?=.*?\bAND\b/i',
            '/=\s*\d+\s*(OR|AND)/i',
            '/\d+\s*(=|!=|<>|>|<|>=|<=)\s*\d+/i',

            // Обходные пути
            '/\bUNION\s*([\s\*\+-]+)?\bSELECT\b/i', // UNION с пробелами и символами
            '/\bSELECT\s*\*?\s*FROM\b/i',
            '/--[ \t]/',           // комментарии
            '/#/',                  // MySQL комментарии
            '/;\s*$/',               // точка с запятой в конце
            '/\'\s*(OR|AND)\s*\'/i', // ' OR '1'='1
            '/\bWAITFOR\s+DELAY\b/i', // SQL Server
            '/\bPG_SLEEP\b/i',        // PostgreSQL
            '/\b(ASCII|CHAR|CHR)\s*\(/i',
            '/\bSUBSTRING\s*\(/i',
        ];

        foreach ($patterns as $p) {
            if (preg_match($p, $normalized)) {
                return true;
            }
        }

        // Дополнительно: проверка на наличие множества кавычек или экранирования
        if (substr_count($text, "'") > 2 || substr_count($text, '"') > 2) {
            return true;
        }

        return false;
    }

    /**
     * Детектирует XSS-атаки, включая скрытые теги, события и схемы.
     */
    public static function detectXss(string $text): bool
    {
        // Нормализация: удаляем лишние пробелы внутри тегов
        $normalized = preg_replace('/\s+/', ' ', $text);

        $patterns = [
            // Основные теги
            '/<\s*(script|iframe|object|embed|applet|meta|style|link|base|form|input|button|textarea|select|option|svg|img|video|audio|canvas|noscript)\b/i',

            // Теги с атрибутами событий
            '/\bon\w+\s*=/i',  // onclick, onload и т.д.

            // Опасные атрибуты
            '/\b(href|src|action|formaction|data|background|poster|codebase)\s*=\s*[\'"]?\s*(javascript|vbscript|data:text\/html|data:application\/x-javascript)/i',

            // Прямые вызовы javascript:
            '/javascript\s*:/i',
            '/vbscript\s*:/i',
            '/data\s*:\s*text\/html/i',

            // Стили с выражением (устаревшее, но всё ещё может работать)
            '/expression\s*\(/i',

            // URL-схемы
            '/\b(javascript|vbscript|data|file|ftp|http|https)\s*:/i', // слишком широко? Лучше конкретнее

            // Комментарии, которые могут скрывать код
            '/<!--\s*\[if\s*[^\]]*\]>/i',
            '/<!\[CDATA\[.*?\]\]>/i',

            // Экранированные варианты
            '/&#x?[0-9a-f]{1,6};/i', // HTML-сущности могут использоваться для обхода
        ];

        foreach ($patterns as $p) {
            if (preg_match($p, $normalized)) {
                return true;
            }
        }

        // Дополнительно: проверка на наличие символов < и > вне обычного контекста
        if (preg_match('/<[^>]*[a-z]+[^>]*>/i', $text)) {
            // Но может быть легитимный HTML, поэтому используем с осторожностью
            // Здесь можно добавить анализ на опасные конструкции
        }

        return false;
    }

    /**
     * Детектирует инъекции команд с учётом конкатенации, перенаправлений и обфускации.
     */
    public static function detectCommandInjection(string $text): bool
    {
        // Удаляем лишние пробелы
        $normalized = preg_replace('/\s+/', ' ', $text);

        $patterns = [
            // Разделители команд
            '/[;&|]{2,}/',          // &&, ||, ;;, ||, &&, |& и т.д.
            '/[;&|]\s*$/',           // ; или | в конце
            '/`[^`]+`/',             // обратные кавычки
            '/\$\([^)]+\)/',         // $(...)
            '/\$\{[^}]+\}/',         // ${...}
            '/\b(sh|bash|ksh|csh|zsh|fish|cmd|powershell|pwsh)\b/i',

            // Перенаправления
            '/\d*>\s*[&\d]?/',       // >, >>, 2>&1, &>, >&
            '/\d*<\s*[&\d]?/',       // <, <<, <&
            '/\|\s*&/',               // |&

            // Опасные команды
            '/\b(rm|chmod|chown|useradd|userdel|passwd|wget|curl|nc|netcat|telnet|ssh|scp|sftp)\b/i',
            '/\b(cat\s+\/etc\/(passwd|shadow|hosts|sudoers))\b/i',
            '/\b(ls\s+[-la]+\s+\/)/i',
            '/\b(mount|umount|fdisk|mkfs|dd)\b/i',
            '/\b(grep|awk|sed|sort|uniq|xargs|find|which|whereis)\b/i',
            '/\b(perl|python|php|ruby|lua|node)\b/i',

            // Кодирование (например, base64)
            '/\b(base64|base32|hexdump|xxd)\s*-[de]/i',
            '/\becho\s+.*\|\s*base64\s*-d\b/i',

            // PowerShell специфика
            '/-EncodedCommand\s+/i',
            '/-Command\s+/i',
            '/Invoke-Expression/i',
            '/IEX\s+\(/i',
        ];

        foreach ($patterns as $p) {
            if (preg_match($p, $normalized)) {
                return true;
            }
        }

        // Проверка на необычные символы в начале строки
        if (preg_match('/^[;&|`$]/', trim($text))) {
            return true;
        }

        return false;
    }

    /**
     * Санитизирует XSS с помощью экранирования HTML и удаления управляющих символов.
     */
    public static function sanitizeXss(string $text): string
    {
        // Удаляем нулевые байты
        $text = str_replace("\0", '', $text);

        // Экранируем HTML-сущности
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}