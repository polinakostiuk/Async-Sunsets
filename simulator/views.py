from django.db.models import Q
from django.shortcuts import render
from rest_framework import generics, status, viewsets
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import Vulnerability, AttackScenario
from .serializers import (
    RegisterSerializer,
    VulnerabilitySerializer,
    AttackScenarioSerializer,
)
from .permissions import IsAdminUserRole, IsAdminOrReadOnly


class RegisterView(generics.CreateAPIView):
    serializer_class = RegisterSerializer
    permission_classes = [AllowAny]

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        return Response(
            {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'message': 'User registered successfully',
            },
            status=status.HTTP_201_CREATED,
        )


class CurrentUserRoleView(APIView):
    """Повертає профіль поточного користувача та його роль (Admin або User)."""
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user = request.user
        if user.is_staff or user.is_superuser:
            role = 'Admin'
        elif user.groups.filter(name='Guest').exists():
            role = 'Guest'
        else:
            role = 'User'

        return Response(
            {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'role': role,
            },
            status=status.HTTP_200_OK,
        )


class AdminOnlyCheckView(APIView):
    """Перевірка доступу виключно для ролі Admin."""
    permission_classes = [IsAdminUserRole]

    def get(self, request):
        return Response(
            {'message': f'Welcome, Admin {request.user.username}!'},
            status=status.HTTP_200_OK,
        )


class VulnerabilityViewSet(viewsets.ModelViewSet):
    """Перегляд вразливостей для всіх, керування — лише для Admin."""
    queryset = Vulnerability.objects.all().order_by('id')
    serializer_class = VulnerabilitySerializer
    permission_classes = [IsAdminOrReadOnly]


class AttackScenarioViewSet(viewsets.ModelViewSet):
    """
    Публічний перегляд сценаріїв атак (GET /api/scenarios/ та GET /api/scenarios/<id>/),
    пошук за ?search= та категорією ?category=, а також CRUD лише для ролі Admin.
    """
    serializer_class = AttackScenarioSerializer
    permission_classes = [IsAdminOrReadOnly]

    def get_queryset(self):
        queryset = AttackScenario.objects.select_related('vulnerability').all().order_by('id')
        search = self.request.query_params.get('search')
        category = self.request.query_params.get('category')

        if search:
            queryset = queryset.filter(
                Q(name__icontains=search)
                | Q(vulnerability__title__icontains=search)
                | Q(vulnerability__description__icontains=search)
            )
        if category:
            queryset = queryset.filter(vulnerability__category__iexact=category)

        return queryset


# --- Frontend Views ---

def catalog_page(request):
    return render(request, 'simulator/catalog.html')


def auth_page(request):
    return render(request, 'simulator/auth.html')


def sandbox_page(request):
    return render(request, 'simulator/sandbox.html')
