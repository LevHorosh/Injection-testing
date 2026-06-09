<?php

declare(strict_types=1);

session_start();

require __DIR__ . '/../src/config.php';

use App\Config;

if (isset($_SESSION['user_id'])) {
    header('Location: /');
    exit;
}

$pdo = Config::pdo();
$error = null;
$info = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($username === '' || $password === '') {
        $error = 'Логин и пароль обязательны.';
    } else {
        $stmt = $pdo->prepare("SELECT id FROM users WHERE username = :u");
        $stmt->execute([':u' => $username]);
        if ($stmt->fetch()) {
            $error = 'Пользователь с таким логином уже существует.';
        } else {
            $hash = password_hash($password, PASSWORD_DEFAULT);
            $ins = $pdo->prepare("INSERT INTO users (username, password_hash) VALUES (:u, :p)");
            $ins->execute([':u' => $username, ':p' => $hash]);
            $info = 'Регистрация успешна. Теперь вы можете войти.';
        }
    }
}

?>
<!doctype html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Регистрация</title>
    <style>
        * {
            box-sizing: border-box;
        }
        body {
            margin: 0;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            background: linear-gradient(135deg, #f6f7fb 0%, #e5ebff 50%, #fdf5d0 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .auth-wrapper {
            width: 100%;
            max-width: 420px;
            padding: 24px;
        }
        .logo {
            display: flex;
            align-items: center;
            margin-bottom: 24px;
            font-size: 26px;
            font-weight: 600;
            color: #111;
        }
        .logo-mark {
            width: 32px;
            height: 32px;
            border-radius: 8px;
            background: #ffd633;
            display: flex;
            align-items: center;
            justify-content: center;
            margin-right: 10px;
            font-weight: 700;
            color: #111;
        }
        .auth-box {
            background: #fff;
            border-radius: 16px;
            box-shadow: 0 18px 45px rgba(15, 23, 42, 0.15);
            padding: 28px 26px 24px;
        }
        .auth-title {
            font-size: 20px;
            font-weight: 600;
            margin: 0 0 4px;
        }
        .auth-subtitle {
            margin: 0 0 20px;
            font-size: 13px;
            color: #6b7280;
        }
        .error {
            background: #fef2f2;
            border-radius: 10px;
            padding: 10px 12px;
            font-size: 13px;
            color: #b91c1c;
            border: 1px solid #fecaca;
            margin-bottom: 14px;
        }
        .info {
            background: #ecfdf3;
            border-radius: 10px;
            padding: 10px 12px;
            font-size: 13px;
            color: #166534;
            border: 1px solid #bbf7d0;
            margin-bottom: 14px;
        }
        .field {
            margin-bottom: 14px;
        }
        .field label {
            display: block;
            font-size: 13px;
            color: #4b5563;
            margin-bottom: 4px;
        }
        .input {
            width: 100%;
            border-radius: 10px;
            border: 1px solid #d1d5db;
            padding: 9px 11px;
            font-size: 14px;
            outline: none;
            transition: border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease;
            background-color: #f9fafb;
        }
        .input:focus {
            border-color: #2563eb;
            box-shadow: 0 0 0 1px rgba(37, 99, 235, 0.15);
            background-color: #fff;
        }
        .submit-row {
            margin-top: 18px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .btn-primary {
            border: none;
            border-radius: 999px;
            padding: 9px 22px;
            background: #ffd633;
            color: #111827;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            box-shadow: 0 8px 18px rgba(217, 119, 6, 0.25);
            transition: background 0.15s ease, transform 0.1s ease, box-shadow 0.15s ease;
        }
        .btn-primary:hover {
            background: #ffcc00;
            transform: translateY(-1px);
            box-shadow: 0 10px 22px rgba(217, 119, 6, 0.3);
        }
        .btn-primary:active {
            transform: translateY(0);
            box-shadow: 0 5px 12px rgba(217, 119, 6, 0.25);
        }
        .link-small {
            font-size: 13px;
            color: #2563eb;
            text-decoration: none;
        }
        .link-small:hover {
            text-decoration: underline;
        }
        .footer-note {
            margin-top: 10px;
            font-size: 12px;
            color: #9ca3af;
            text-align: center;
        }
    </style>
</head>
<body>
<div class="auth-wrapper">
    <div class="logo">
        <div class="logo-mark">Я</div>
        <span>Почта</span>
    </div>
    <div class="auth-box">
        <h1 class="auth-title">Создание аккаунта</h1>
        <p class="auth-subtitle">Придумайте логин и пароль для входа в вашу почту.</p>

        <?php if ($error): ?>
            <div class="error"><?= htmlspecialchars($error); ?></div>
        <?php endif; ?>
        <?php if ($info): ?>
            <div class="info"><?= htmlspecialchars($info); ?></div>
        <?php endif; ?>

        <form method="post">
            <div class="field">
                <label for="username">Логин</label>
                <input
                    id="username"
                    class="input"
                    type="text"
                    name="username"
                    value="<?= htmlspecialchars($_POST['username'] ?? ''); ?>"
                >
            </div>
            <div class="field">
                <label for="password">Пароль</label>
                <input
                    id="password"
                    class="input"
                    type="password"
                    name="password"
                >
            </div>

            <div class="submit-row">
                <button type="submit" class="btn-primary">Зарегистрироваться</button>
                <a href="/login.php" class="link-small">У меня уже есть аккаунт</a>
            </div>
        </form>
    </div>
    <div class="footer-note">
        Учебный интерфейс регистрации, похожий на Яндекс Почту.
    </div>
</div>
</body>
</html>

