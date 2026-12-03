# 🛡️ SecureFlow — Інтерактивний симулятор кібератак та захисту вебзастосунків

Вебзастосунок на базі **Django + Django REST Framework + PostgreSQL (Neon)** для вивчення та тестування сценаріїв кібератак (**SQL Injection**, **XSS**, **Broken Access Control**) у двох режимах: уразливому (`Vulnerable`) та захищеному (`Secure`), із миттєвими сповіщеннями у **Discord** через Webhook.

---

## 👥 Команда та розподіл обов'язків
* **Владислава Штомпіль (`Vlada-sht`)**: підключення PostgreSQL (Neon), JWT-автентифікація (`/api/auth/*`), система ролей та дозволів (`Guest`, `User`, `Admin`), REST API сценаріїв та вразливостей (`/api/scenarios/*`, `/api/vulnerabilities/*`), клієнтські сторінки входу/реєстрації та каталогу сценаріїв з пошуком і адмін-панеллю, інтеграція Discord Webhook та фінальна документація.
* **Поліна Костюк (`polinakostiuk`)**: моделі БД, команди наповнення тестовими даними (`seed_scenarios`, `seed_users`), рушій симуляції атак (`engine.py`), API запуску симуляцій та логів (`/api/simulations/*`, `/api/admin/logs/`), клієнтська сторінка пісочниці (`/sandbox/`), модуль форматування Discord-повідомлень (`alerts/discord_notifier.py`).

---

## ⚙️ Встановлення та запуск проєкту

1. **Клонуйте репозиторій та створіть віртуальне середовище:**
   ```bash
   git clone https://github.com/polinakostiuk/Async-Sunsets.git
   cd Async-Sunsets
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # Linux / macOS:
   source venv/bin/activate
   ```

2. **Встановіть залежності:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Налаштуйте змінні оточення (`.env`):**
   Створіть файл `.env` у корені проєкту на основі `.env.example` та заповніть параметри БД і Discord Webhook:
   ```env
   SECRET_KEY=django-insecure-coa$a(c&q^*bxt3*c-h!1@bvaf9y@coc3-efkbmuft1!@4djza
   DEBUG=True
   DB_NAME=neondb
   DB_USER=neondb_owner
   DB_PASSWORD=npg_7ouT3HAMXVmw
   DB_HOST=ep-old-block-bde3eg6d.c-8.us-east-2.aws.neon.tech
   DB_PORT=5432
   DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/1577962396037812327/4OhyjCM7hMrhjoq0cv72bGmfAFxXinmi-AZPpYF1TlNKa9-E-Mr8yYGGGBhluC5dxkc9
   ```

4. **Виконайте міграції та наповніть базу тестовими даними:**
   ```bash
   python manage.py migrate
   python manage.py seed_users
   python manage.py seed_scenarios
   ```

5. **Запустіть сервер:**
   ```bash
   python manage.py runserver
   ```
   * **Каталог сценаріїв:** `http://127.0.0.1:8000/`
   * **Вхід / Реєстрація:** `http://127.0.0.1:8000/login/`
   * **Пісочниця симуляцій:** `http://127.0.0.1:8000/sandbox/`

---

## 🔑 Тестові облікові записи
| Роль | Логін (`username`) | Пароль | Права доступу |
| :--- | :--- | :--- | :--- |
| **Guest** | *Без входу* | — | Перегляд каталогу сценаріїв та деталей коду |
| **User** | `regular_user` | `UserPassword123!` | Перегляд каталогу, запуск симуляцій у пісочниці, перегляд власної історії |
| **Admin** | `admin_user` | `AdminPassword123!` | Повний доступ: створення/редагування/видалення сценаріїв, перегляд усіх логів |

---

## 🧪 Запуск автоматичних тестів
```bash
python manage.py test
```