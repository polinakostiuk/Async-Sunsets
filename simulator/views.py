from rest_framework import generics, status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from .serializers import RegisterSerializer
from .permissions import IsAdminUserRole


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