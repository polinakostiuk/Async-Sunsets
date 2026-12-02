ATTACK_CHAINS = {
    "SQLI": {
        "steps": [
            "Розвідка: пошук поля вводу",
            "Ін'єкція payload у SQL-запит",
            "Обхід перевірки пароля",
            "Доступ до даних користувачів",
        ],
        "defense": "Параметризовані запити",
        "blocked_at": 1,
    },
    "XSS": {
        "steps": [
            "Пошук поля без екранування",
            "Вставка скрипта в коментар",
            "Скрипт виконується в браузері жертви",
            "Крадіжка сесійного cookie",
        ],
        "defense": "Екранування виводу",
        "blocked_at": 2,
    },
    "BAC": {
        "steps": [
            "Вхід під власним акаунтом",
            "Зміна id ресурсу в запиті",
            "Сервер віддає чужий запис",
            "Витік чужих даних",
        ],
        "defense": "Перевірка власника ресурсу",
        "blocked_at": 2,
    },
}


def run_simulation(category: str, is_secure_mode: bool) -> dict:

    if category not in ATTACK_CHAINS:
        raise ValueError(f"Невідома категорія: {category}")
    chain = ATTACK_CHAINS[category]
    blocked_at = chain["blocked_at"] if is_secure_mode else None

    steps = []
    for index, name in enumerate(chain["steps"]):
        if blocked_at is None or index < blocked_at:
            status = "passed"
        elif index == blocked_at:
            status = "blocked"
        else:
            status = "skipped"
        steps.append({"order": index + 1, "name": name, "status": status})

    return {
        "blocked": blocked_at is not None,
        "blocked_at_step": None if blocked_at is None else blocked_at + 1,
        "defense": chain["defense"] if is_secure_mode else None,
        "steps": steps,
    }