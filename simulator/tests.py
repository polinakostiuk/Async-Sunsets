from django.urls import reverse
from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.test import APITestCase
from .models import Vulnerability, AttackScenario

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


class AttackScenarioAPITests(APITestCase):
    def setUp(self):
        self.list_url = reverse('scenario-list')
        self.regular_user = User.objects.create_user(
            username='user_crud',
            password='UserPassword123',
            is_staff=False,
        )
        self.admin_user = User.objects.create_user(
            username='admin_crud',
            password='AdminPassword123',
            is_staff=True,
        )
        self.vuln = Vulnerability.objects.create(
            title='SQL Injection',
            category='SQLI',
            description='SQL injection via raw string formatting',
            remediation='Use parameterized queries',
        )
        self.scenario = AttackScenario.objects.create(
            vulnerability=self.vuln,
            name='Login Bypass SQLi',
            vulnerable_code_snippet="SELECT * FROM users WHERE name = '" + "{input}'",
            secure_code_snippet='SELECT * FROM users WHERE name = %s',
            payload_example="' OR '1'='1",
            is_active=True,
        )
        self.detail_url = reverse('scenario-detail', kwargs={'pk': self.scenario.pk})

    def test_public_can_view_scenarios_list_and_detail(self):
        list_res = self.client.get(self.list_url)
        self.assertEqual(list_res.status_code, status.HTTP_200_OK)
        self.assertEqual(len(list_res.data), 1)

        detail_res = self.client.get(self.detail_url)
        self.assertEqual(detail_res.status_code, status.HTTP_200_OK)
        self.assertEqual(detail_res.data['name'], 'Login Bypass SQLi')

    def test_guest_create_scenario_returns_401(self):
        payload = {
            'vulnerability': self.vuln.id,
            'name': 'Unauthorized Scenario',
            'vulnerable_code_snippet': 'bad()',
            'secure_code_snippet': 'good()',
            'payload_example': '1=1',
        }
        response = self.client.post(self.list_url, payload, format='json')
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_regular_user_create_scenario_returns_403(self):
        self.client.force_authenticate(user=self.regular_user)
        payload = {
            'vulnerability': self.vuln.id,
            'name': 'Forbidden Scenario',
            'vulnerable_code_snippet': 'bad()',
            'secure_code_snippet': 'good()',
            'payload_example': '1=1',
        }
        response = self.client.post(self.list_url, payload, format='json')
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_admin_create_scenario_success_201(self):
        self.client.force_authenticate(user=self.admin_user)
        payload = {
            'vulnerability': self.vuln.id,
            'name': 'Union SQLi',
            'vulnerable_code_snippet': 'query(user_input)',
            'secure_code_snippet': 'query_safe(user_input)',
            'payload_example': 'UNION SELECT * FROM users',
            'is_active': True,
        }
        response = self.client.post(self.list_url, payload, format='json')
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(AttackScenario.objects.count(), 2)

    def test_admin_create_invalid_scenario_fails_400(self):
        self.client.force_authenticate(user=self.admin_user)
        payload = {
            'vulnerability': self.vuln.id,
            'name': '   ',
            'vulnerable_code_snippet': '',
            'secure_code_snippet': '',
            'payload_example': '',
        }
        response = self.client.post(self.list_url, payload, format='json')
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_admin_update_and_delete_scenario(self):
        self.client.force_authenticate(user=self.admin_user)
        patch_res = self.client.patch(
            self.detail_url, {'name': 'Updated SQLi Scenario'}, format='json'
        )
        self.assertEqual(patch_res.status_code, status.HTTP_200_OK)
        self.assertEqual(patch_res.data['name'], 'Updated SQLi Scenario')

        del_res = self.client.delete(self.detail_url)
        self.assertEqual(del_res.status_code, status.HTTP_204_NO_CONTENT)
        self.assertEqual(AttackScenario.objects.count(), 0)