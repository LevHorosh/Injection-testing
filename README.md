## PHP Security Demo App

Простой учебный проект на PHP, демонстрирующий:

- **Авторизацию и регистрацию пользователей**
- **Форму отправки письма другому пользователю**
- **Детектирование SQL-инъекций и XSS во вводимом тексте**
- **Экспорт метрик атак и нагрузки для Prometheus/Grafana**

### Стек

- **Nginx** (reverse proxy, web-сервер)
- **PHP 8.2 FPM**
- **MySQL 8 + phpMyAdmin**
- **Prometheus + Grafana**

### Структура

- **`docker-compose.yml`**: все сервисы (nginx, php-fpm, mysql, phpmyadmin, prometheus, grafana)
- **`nginx/default.conf`**: конфиг nginx, проброс `/` и `/metrics` на PHP
- **`monitoring/prometheus.yml`**: конфиг Prometheus (scrape `/metrics` на nginx)
- **`public/`**: публичные PHP-страницы (`index.php`, `login.php`, `register.php`, `logout.php`, `metrics.php`)
- **`src/`**:
  - **`config.php`**: подключение к БД
  - **`init_db.php`**: создание таблиц и пользователя `admin`/`12345`
  - **`lib/Security.php`**: простые детекторы SQLi/XSS + санация XSS
  - **`lib/Metrics.php`**: работа с таблицей метрик в MySQL

### Запуск

1. **Поднять контейнеры**

   ```bash
   cd /Users/gennadijhorosilov/Documents/kurs
   docker-compose up -d
   ```

2. **Инициализировать базу данных (таблицы + пользователь admin/12345)**

   ```bash
   docker-compose exec php php /var/www/html/src/init_db.php
   ```

3. **Доступ к приложениям**

- **Веб-приложение**: `http://localhost:8080`
  - Страница входа: `/login.php`
  - Регистрация: `/register.php`
  - Главная (после логина): `/`
- **phpMyAdmin**: `http://localhost:8081` (host `db`, user `root`, password `rootpassword`)
- **Prometheus**: `http://localhost:9090`
- **Grafana**: `http://localhost:3000` (логин/пароль `admin`/`admin`)

### Логика безопасности

- **Главная страница** (`index.php`) содержит форму:
  - поле получателя
  - поле текста письма
- При отправке сообщения:
  - **SQL-инъекция** (ключевые слова `UNION`, `SELECT`, `DROP`, `OR 1=1`, `;`, `--` и др.):
    - **выводится сообщение** об атаке,
    - письмо **не сохраняется**,
    - в БД увеличивается счётчик `sqli_attacks_total`.
  - **XSS** (теги `<script>`, обработчики событий `on...=`, `javascript:` и т.п.):
    - текст **очищается** через `htmlspecialchars`,
    - сохраняется уже **безопасный** вариант,
    - пользователю показывается сообщение об обнаруженной XSS,
    - увеличивается счётчик `xss_attacks_total`.
  - **Остальные случаи**:
    - сообщение сохраняется как есть,
    - выводится сообщение об успешной отправке.

### Метрики (Prometheus endpoint)

- Endpoint: **`http://localhost:8080/metrics`**
- Реализован в файле `public/metrics.php`.
- Формат: **Prometheus text format**.
- Экспортируются метрики:

```text
sqli_attacks_total   # counter, количество обнаруженных попыток SQL-инъекции
xss_attacks_total    # counter, количество обнаруженных попыток XSS
nginx_cpu_load_1m    # gauge, приближённая загрузка CPU nginx (1-минутный load average)
```

Метрики счётчиков читаются из таблицы `metrics` в MySQL, а `nginx_cpu_load_1m` считается через `sys_getloadavg()` как приближение нагрузки веб-сервера nginx.

### Настройка Grafana

1. Зайдите в Grafana (`http://localhost:3000`, логин/пароль: `admin`/`admin`).
2. Добавьте **Data Source** типа Prometheus:
   - URL: `http://prometheus:9090`
3. Создайте Dashboard и панели с запросами, например:
   - `sqli_attacks_total`
   - `xss_attacks_total`
   - `nginx_cpu_load_1m`

