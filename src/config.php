<?php

declare(strict_types=1);

namespace App;

use PDO;
use PDOException;

class Config
{
    public const DB_HOST = 'db';
    public const DB_NAME = 'security_app';
    public const DB_USER = 'appuser';
    public const DB_PASS = 'apppassword';

    public static function pdo(): PDO
    {
        static $pdo = null;
        if ($pdo === null) {
            $dsn = 'mysql:host=' . self::DB_HOST . ';dbname=' . self::DB_NAME . ';charset=utf8mb4';
            try {
                $pdo = new PDO($dsn, self::DB_USER, self::DB_PASS, [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                ]);
            } catch (PDOException $e) {
                die('DB connection error: ' . $e->getMessage());
            }
        }
        return $pdo;
    }
}

