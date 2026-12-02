from .simulation_views import RunSimulationView
from .history_views import AdminLogsView, SimulationHistoryView
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from .views import (
    RegisterView,
    CurrentUserRoleView,
    AdminOnlyCheckView,
    VulnerabilityViewSet,
    AttackScenarioViewSet,
)

router = DefaultRouter()
router.register(r'scenarios', AttackScenarioViewSet, basename='scenario')
router.register(r'vulnerabilities', VulnerabilityViewSet, basename='vulnerability')

urlpatterns = [
    path('auth/register/', RegisterView.as_view(), name='auth-register'),
    path('auth/login/', TokenObtainPairView.as_view(), name='auth-login'),
    path('auth/refresh/', TokenRefreshView.as_view(), name='auth-refresh'),
    path('auth/me/', CurrentUserRoleView.as_view(), name='auth-me'),
    path('auth/admin-check/', AdminOnlyCheckView.as_view(), name='auth-admin-check'),
    path('', include(router.urls)),
    path("simulations/run/", RunSimulationView.as_view(), name="simulation-run"),
    path("simulations/history/", SimulationHistoryView.as_view(), name="simulation-history"),
    path("admin/logs/", AdminLogsView.as_view(), name="admin-logs"),
]