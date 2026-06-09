<?php

declare(strict_types=1);

session_start();

require __DIR__ . '/../src/config.php';
require __DIR__ . '/../src/lib/Security.php';
require __DIR__ . '/../src/lib/Metrics.php';
require __DIR__ . '/../src/lib/SqlInjectionDetector.php';
require __DIR__ . '/../src/lib/CommandInjectionDetector.php';
require __DIR__ . '/../src/lib/XssDetector.php';

use App\Config;
use App\Lib\Metrics;
use App\Lib\Security;
use App\Lib\SqlInjectionDetector;
use App\Lib\CommandInjectionDetector;
use App\Lib\XssDetector;

$pdo = Config::pdo();

// Микросервисы обнаружения атак
$sqlDetector = new SqlInjectionDetector();
$commandDetector = new CommandInjectionDetector();
$xssDetector = new XssDetector();

$error = null;
$info = null;

if (!isset($_SESSION['user_id'])) {
    header('Location: /login.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $recipient = trim($_POST['recipient'] ?? '');
    $body = trim($_POST['body'] ?? '');

    if ($body === '' || $recipient === '') {
        $error = 'Получатель и текст письма обязательны.';
    } else {
        // Проверяем и тело письма, и поле "Кому" на наличие атак через отдельные микросервисы

        // Командные инъекции
        $hasCommandInBody = $commandDetector->isAttackCommand($body);
        $hasCommandInRecipient = $commandDetector->isAttackCommand($recipient);
        $isCommand = $hasCommandInBody || $hasCommandInRecipient;

        // SQL-инъекции
        $hasSqlInBody = $sqlDetector->isAttackSQL($body);
        $hasSqlInRecipient = $sqlDetector->isAttackSQL($recipient);
        $isSql = $hasSqlInBody || $hasSqlInRecipient;

        // XSS (проверяем только тело письма)
        $isXss = $xssDetector->isAttackXSS($body);
        if ($isCommand) {
            $commandDetector->onAttackDetected();
            $error = 'Обнаружена возможная командная инъекция! Письмо не отправлено.';}
        elseif ($isSql) {
            $sqlDetector->onAttackDetected();
            $error = 'Обнаружена возможная SQL-инъекция! Письмо не отправлено.';}
        elseif ($isXss) {
            $xssDetector->onAttackDetected();
            $sanitized = $xssDetector->sanitize($body);
            $stmt = $pdo->prepare("INSERT INTO messages (sender_id, recipient, body) VALUES (:sid, :r, :b)");
            $stmt->execute([
                ':sid' => $_SESSION['user_id'],
                ':r' => $recipient,
                ':b' => $sanitized,
            ]);
            $info = 'Обнаружена XSS-атака. Введённый текст был очищен и сохранён в безопасном виде.';
            $body = $sanitized;}
        else {
            $stmt = $pdo->prepare("INSERT INTO messages (sender_id, recipient, body) VALUES (:sid, :r, :b)");
            $stmt->execute([
                ':sid' => $_SESSION['user_id'],
                ':r' => $recipient,
                ':b' => $body,
            ]);
            $info = 'Письмо успешно отправлено.';
        }
    }
}

?>
<!doctype html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Почта</title>
    <style>
        * {
            box-sizing: border-box;
        }
        body {
            margin: 0;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            background-color: #f6f7fb;
            height: 100vh;
            display: flex;
            flex-direction: column;
        }
        .layout {
            display: grid;
            grid-template-rows: 56px 1fr;
            grid-template-columns: 1fr;
            height: 100vh;
        }
        .topbar {
            background: #ffffff;
            border-bottom: 1px solid #e5e7eb;
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0 18px;
        }
        .topbar-left {
            display: flex;
            align-items: center;
            gap: 12px;
        }
        .logo-mark {
            width: 28px;
            height: 28px;
            border-radius: 7px;
            background: #ffd633;
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: 700;
            color: #111827;
            font-size: 18px;
        }
        .logo-text {
            font-size: 18px;
            font-weight: 600;
            color: #111827;
        }
        .topbar-right {
            display: flex;
            align-items: center;
            gap: 14px;
            font-size: 13px;
            color: #4b5563;
        }
        .user-pill {
            background: #f3f4f6;
            border-radius: 999px;
            padding: 4px 10px;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .user-avatar {
            width: 22px;
            height: 22px;
            border-radius: 999px;
            background: #dbeafe;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 12px;
            font-weight: 600;
            color: #1d4ed8;
        }
        .logout-link {
            color: #2563eb;
            text-decoration: none;
            font-size: 13px;
        }
        .logout-link:hover {
            text-decoration: underline;
        }
        .content {
            display: grid;
            grid-template-columns: 220px 1fr;
            height: calc(100vh - 56px);
        }
        .sidebar {
            background: #f9fafb;
            border-right: 1px solid #e5e7eb;
            padding: 16px 12px;
            display: flex;
            flex-direction: column;
            gap: 12px;
        }
        .compose-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            border-radius: 999px;
            padding: 8px 16px;
            border: none;
            background: #ffd633;
            color: #111827;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            box-shadow: 0 10px 20px rgba(217, 119, 6, 0.25);
            margin-bottom: 8px;
        }
        .compose-btn:hover {
            background: #ffcc00;
        }
        .sidebar-section-title {
            font-size: 11px;
            text-transform: uppercase;
            color: #9ca3af;
            margin: 8px 0 4px;
            padding: 0 4px;
        }
        .nav-item {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 6px 8px;
            border-radius: 8px;
            font-size: 13px;
            color: #374151;
            cursor: default;
        }
        .nav-item.active {
            background: #e5edff;
            color: #1d4ed8;
            font-weight: 500;
        }
        .nav-title {
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .nav-dot {
            width: 6px;
            height: 6px;
            border-radius: 999px;
            background: #22c55e;
        }
        .nav-count {
            font-size: 11px;
            color: #6b7280;
        }
        .main {
            padding: 16px 20px;
            display: flex;
            flex-direction: column;
            gap: 12px;
        }
        .toolbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .toolbar-title {
            font-size: 18px;
            font-weight: 600;
            color: #111827;
        }
        .toolbar-sub {
            font-size: 12px;
            color: #6b7280;
        }
        .status-badges {
            display: flex;
            gap: 8px;
            font-size: 11px;
        }
        .badge {
            border-radius: 999px;
            padding: 4px 9px;
            background: #eff6ff;
            color: #1d4ed8;
        }
        .badge.error {
            background: #fef2f2;
            color: #b91c1c;
        }
        .badge.ok {
            background: #ecfdf3;
            color: #15803d;
        }
        .compose-panel {
            background: #ffffff;
            border-radius: 16px;
            box-shadow: 0 14px 40px rgba(15, 23, 42, 0.12);
            padding: 16px 18px 14px;
            max-width: 720px;
        }
        .compose-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 10px;
        }
        .compose-title {
            font-size: 15px;
            font-weight: 600;
        }
        .compose-hint {
            font-size: 11px;
            color: #9ca3af;
        }
        .error-box, .info-box {
            border-radius: 10px;
            padding: 8px 10px;
            font-size: 13px;
            margin-bottom: 10px;
        }
        .error-box {
            background: #fef2f2;
            border: 1px solid #fecaca;
            color: #b91c1c;
        }
        .info-box {
            background: #ecfdf3;
            border: 1px solid #bbf7d0;
            color: #166534;
        }
        .field-row {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 8px;
        }
        .field-label {
            width: 64px;
            font-size: 13px;
            color: #6b7280;
        }
        .field-input {
            flex: 1;
        }
        .input, .textarea {
            width: 100%;
            border-radius: 8px;
            border: 1px solid #d1d5db;
            padding: 7px 9px;
            font-size: 14px;
            outline: none;
            background: #f9fafb;
            transition: border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease;
        }
        .input:focus, .textarea:focus {
            border-color: #2563eb;
            box-shadow: 0 0 0 1px rgba(37, 99, 235, 0.14);
            background: #ffffff;
        }
        .textarea {
            min-height: 140px;
            resize: vertical;
        }
        .compose-footer {
            margin-top: 10px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .btn-send {
            border: none;
            border-radius: 999px;
            padding: 8px 18px;
            background: #22c55e;
            color: #ffffff;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            box-shadow: 0 10px 22px rgba(22, 163, 74, 0.3);
        }
        .btn-send:hover {
            background: #16a34a;
        }
        .small-muted {
            font-size: 11px;
            color: #9ca3af;
        }
    </style>
</head>
<body>
<div class="layout">
    <header class="topbar">
        <div class="topbar-left">
            <div class="logo-mark">Я</div>
            <div class="logo-text">Почта</div>
        </div>
        <div class="topbar-right">
            <div class="user-pill">
                <div class="user-avatar">
                    <?= htmlspecialchars(mb_substr($_SESSION['username'] ?? 'U', 0, 1)); ?>
                </div>
                <span><?= htmlspecialchars($_SESSION['username'] ?? ''); ?></span>
            </div>
            <a class="logout-link" href="/logout.php">Выйти</a>
        </div>
    </header>
    <div class="content">
        <aside class="sidebar">
            <button type="button" class="compose-btn">Написать</button>

            <div class="sidebar-section-title">Папки</div>
            <div class="nav-item active">
                <div class="nav-title">
                    <span class="nav-dot"></span>
                    <span>Входящие</span>
                </div>
                <span class="nav-count">демо</span>
            </div>
            <div class="nav-item">
                <div class="nav-title">
                    <span>Отправленные</span>
                </div>
            </div>
            <div class="nav-item">
                <div class="nav-title">
                    <span>Черновики</span>
                </div>
            </div>
        </aside>
        <main class="main">
            <div class="toolbar">
                <div>
                    <div class="toolbar-title">Новое письмо</div>
                </div>
                <div class="status-badges">
                    <?php if ($error): ?>
                        <span class="badge error">Есть ошибка</span>
                    <?php elseif ($info): ?>
                        <span class="badge ok">Успешно</span>
                    <?php else: ?>
                        <span class="badge">Готово к отправке</span>
                    <?php endif; ?>
                </div>
            </div>

            <section class="compose-panel">
                <div class="compose-header">
                    <div class="compose-title">Написать письмо</div>
                    <div class="compose-hint">
                        SQLi, командные инъекции и XSS в получателе и тексте письма будут автоматически перехвачены.
                    </div>
                </div>

                <?php if ($error): ?>
                    <div class="error-box"><?= htmlspecialchars($error); ?></div>
                <?php endif; ?>
                <?php if ($info): ?>
                    <div class="info-box"><?= htmlspecialchars($info); ?></div>
                <?php endif; ?>

                <form method="post">
                    <div class="field-row">
                        <div class="field-label">Кому</div>
                        <div class="field-input">
                            <input
                                class="input"
                                type="text"
                                name="recipient"
                                value="<?= htmlspecialchars($_POST['recipient'] ?? ''); ?>"
                            >
                        </div>
                    </div>
                    <div class="field-row">
                        <div class="field-label">Тема</div>
                        <div class="field-input">
                            <input
                                class="input"
                                type="text"
                                name="subject"
                                placeholder="Учебное сообщение"
                                disabled
                            >
                        </div>
                    </div>
                    <div class="field-row" style="align-items: flex-start;">
                        <div class="field-label">Текст</div>
                        <div class="field-input">
                            <textarea
                                class="textarea"
                                name="body"
                            ><?= htmlspecialchars($body ?? ($_POST['body'] ?? '')); ?></textarea>
                        </div>
                    </div>

                    <div class="compose-footer">
                        <button type="submit" class="btn-send">Отправить</button>
                        <span class="small-muted">
                            Попробуйте ввести SQL или XSS, чтобы увидеть реакцию защиты.
                        </span>
                    </div>
                </form>
            </section>

        </main>
    </div>
</div>
</body>
</html>

