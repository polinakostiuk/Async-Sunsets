from django.core.management.base import BaseCommand

from simulator.models import AttackScenario, Vulnerability

SEED = [
    {
        "title": "SQL Injection у формі входу",
        "category": "SQLI",
        "description": (
            "Користувацький ввід підставляється в SQL-запит як текст, тому атакуючий "
            "змінює логіку запиту та обходить перевірку пароля."
        ),
        "remediation": (
            "Параметризовані запити (ORM або placeholders), валідація вхідних даних, "
            "мінімальні права облікового запису БД."
        ),
        "scenario": {
            "name": "Обхід входу через SQL-ін'єкцію",
            "vulnerable_code_snippet": (
                "query = f\"SELECT * FROM users WHERE name = '{name}' AND password = '{password}'\"\n"
                "cursor.execute(query)"
            ),
            "secure_code_snippet": (
                "cursor.execute(\n"
                "    \"SELECT * FROM users WHERE name = %s AND password = %s\",\n"
                "    [name, password],\n"
                ")"
            ),
            "payload_example": "name: admin' --",
        },
    },
    {
        "title": "Stored XSS у коментарях",
        "category": "XSS",
        "description": (
            "Ввід користувача виводиться на сторінці без екранування, тому в браузері "
            "інших відвідувачів виконується чужий скрипт."
        ),
        "remediation": (
            "Екранування виводу (автоекранування шаблонів), валідація вводу, "
            "заголовок Content-Security-Policy."
        ),
        "scenario": {
            "name": "Виконання скрипта через коментар",
            "vulnerable_code_snippet": (
                "from django.utils.safestring import mark_safe\n"
                "html = mark_safe(comment.text)"
            ),
            "secure_code_snippet": (
                "# Шаблон Django екранує вивід автоматично\n"
                "{{ comment.text }}"
            ),
            "payload_example": "<script>alert('XSS')</script>",
        },
    },
    {
        "title": "Broken Access Control: доступ до чужих даних",
        "category": "BAC",
        "description": (
            "Сервер не перевіряє, що ресурс належить користувачу, тому зміна "
            "ідентифікатора в запиті відкриває чужі дані."
        ),
        "remediation": (
            "Перевіряти власника ресурсу та роль на сервері для кожного запиту, "
            "не покладатися на приховані посилання."
        ),
        "scenario": {
            "name": "Перегляд чужого запису за зміненим id",
            "vulnerable_code_snippet": (
                "def get_log(request, log_id):\n"
                "    return SimulationLog.objects.get(pk=log_id)"
            ),
            "secure_code_snippet": (
                "def get_log(request, log_id):\n"
                "    return SimulationLog.objects.get(pk=log_id, user=request.user)"
            ),
            "payload_example": "GET /api/logs/2/ від користувача з id=1",
        },
    },
]


class Command(BaseCommand):
    help = "Створює початкові вразливості та сценарії атак для симуляції."

    def handle(self, *args, **options):
        created_count = 0
        for item in SEED:
            vulnerability, created = Vulnerability.objects.update_or_create(
                title=item["title"],
                defaults={
                    "category": item["category"],
                    "description": item["description"],
                    "remediation": item["remediation"],
                },
            )
            created_count += int(created)
            AttackScenario.objects.update_or_create(
                vulnerability=vulnerability,
                name=item["scenario"]["name"],
                defaults={**item["scenario"], "is_active": True},
            )
        self.stdout.write(self.style.SUCCESS(
            f"Готово: {len(SEED)} сценарії(в), нових вразливостей: {created_count}."
        ))