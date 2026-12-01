from django.urls import reverse
from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.test import APITestCase

User = get_user_model()


class AuthTests(APITestCase):
    def setUp(self):
        self.register_url = reverse('auth-register')
        self.login_url = reverse('auth-login')
        self.existing_user = User.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='StrongPassword123',
        )

    def test_register_success(self):
        data = {
            'username': 'newuser',
            'email': 'new@example.com',
            'password': 'NewPassword123',
        }
        response = self.client.post(self.register_url, data, format='json')
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data['username'], 'newuser')
        self.assertTrue(User.objects.filter(username='newuser').exists())

    def test_register_duplicate_username_fails(self):
        data = {
            'username': 'testuser',
            'password': 'AnotherPassword123',
        }
        response = self.client.post(self.register_url, data, format='json')
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_login_success_returns_jwt_tokens(self):
        data = {
            'username': 'testuser',
            'password': 'StrongPassword123',
        }
        response = self.client.post(self.login_url, data, format='json')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn('access', response.data)
        self.assertIn('refresh', response.data)

    def test_login_wrong_password_fails(self):
        data = {
            'username': 'testuser',
            'password': 'WrongPassword',
        }
        response = self.client.post(self.login_url, data, format='json')
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)


class RolePermissionsTests(APITestCase):
    def setUp(self):
        self.me_url = reverse('auth-me')
        self.admin_check_url = reverse('auth-admin-check')

        self.regular_user = User.objects.create_user(
            username='regular_user',
            password='UserPassword123',
            is_staff=False,
        )
        self.admin_user = User.objects.create_user(
            username='admin_user',
            password='AdminPassword123',
            is_staff=True,
        )

    def test_guest_without_token_gets_401(self):
        response = self.client.get(self.me_url)
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_regular_user_gets_own_role(self):
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(self.me_url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data['role'], 'User')

    def test_regular_user_forbidden_on_admin_endpoint_403(self):
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(self.admin_check_url)
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_admin_user_allowed_on_admin_endpoint_200(self):
        self.client.force_authenticate(user=self.admin_user)
        response = self.client.get(self.admin_check_url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)