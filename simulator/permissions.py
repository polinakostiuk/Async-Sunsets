from rest_framework.permissions import BasePermission, SAFE_METHODS


class IsAdminUserRole(BasePermission):
    """
    Доступ лише для адміністраторів (Admin: is_staff=True або is_superuser=True).
    Неавторизовані отримують 401, звичайні User отримують 403.
    """
    def has_permission(self, request, view):
        return bool(
            request.user
            and request.user.is_authenticated
            and (request.user.is_staff or request.user.is_superuser)
        )


class IsAdminOrReadOnly(BasePermission):
    """
    Guest і User можуть переглядати (GET, HEAD, OPTIONS).
    Створювати, редагувати та видаляти (POST, PUT, DELETE) може лише Admin.
    """
    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return bool(
            request.user
            and request.user.is_authenticated
            and (request.user.is_staff or request.user.is_superuser)
        )


class IsUserRole(BasePermission):
    """
    Доступ для авторизованих користувачів (User та Admin) — наприклад, для запуску симуляцій.
    Користувачі в групі 'Guest' або без токена не мають доступу.
    """
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        if request.user.groups.filter(name='Guest').exists() and not request.user.is_staff:
            return False
        return True