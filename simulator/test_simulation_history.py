from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from rest_framework.test import APIClient

from simulator.models import AttackScenario, SimulationLog, Vulnerability

HISTORY_URL = "/api/simulations/history/"
ADMIN_LOGS_URL = "/api/admin/logs/"


class HistoryApiTestBase(TestCase):
    def setUp(self):
        User = get_user_model()
        self.alice = User.objects.create_user(username="alice", password="pass12345")
        self.bob = User.objects.create_user(username="bob", password="pass12345")
        self.guest = User.objects.create_user(username="guest", password="pass12345")
        self.guest.groups.add(Group.objects.get_or_create(name="Guest")[0])
        self.admin = User.objects.create_user(
            username="boss", password="pass12345", is_staff=True, is_superuser=True
        )

        vulnerability = Vulnerability.objects.create(
            title="SQL Injection",
            category="SQLI",
            description="d",
            remediation="r",
        )
        scenario = AttackScenario.objects.create(
            vulnerability=vulnerability,
            name="Login bypass",
            vulnerable_code_snippet="v",
            secure_code_snippet="s",
            payload_example="p",
        )
        SimulationLog.objects.create(
            user=self.alice, scenario=scenario, is_secure_mode=True, is_blocked=True
        )
        SimulationLog.objects.create(
            user=self.alice, scenario=scenario, is_secure_mode=False, is_blocked=False
        )
        SimulationLog.objects.create(
            user=self.bob, scenario=scenario, is_secure_mode=False, is_blocked=False
        )
        self.client = APIClient()


class SimulationHistoryTests(HistoryApiTestBase):
    def test_request_without_token_returns_401(self):
        self.assertEqual(self.client.get(HISTORY_URL).status_code, 401)

    def test_guest_user_returns_403(self):
        self.client.force_authenticate(self.guest)
        self.assertEqual(self.client.get(HISTORY_URL).status_code, 403)

    def test_user_sees_only_own_runs(self):
        self.client.force_authenticate(self.alice)
        response = self.client.get(HISTORY_URL)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data), 2)
        self.assertTrue(all(row["username"] == "alice" for row in response.data))

    def test_user_without_runs_gets_empty_list(self):
        newcomer = get_user_model().objects.create_user(
            username="newbie", password="pass12345"
        )
        self.client.force_authenticate(newcomer)
        response = self.client.get(HISTORY_URL)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(list(response.data), [])


class AdminLogsTests(HistoryApiTestBase):
    def test_request_without_token_returns_401(self):
        self.assertEqual(self.client.get(ADMIN_LOGS_URL).status_code, 401)

    def test_regular_user_returns_403(self):
        self.client.force_authenticate(self.alice)
        self.assertEqual(self.client.get(ADMIN_LOGS_URL).status_code, 403)

    def test_admin_sees_all_logs(self):
        self.client.force_authenticate(self.admin)
        response = self.client.get(ADMIN_LOGS_URL)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data), 3)
        self.assertEqual(
            {row["username"] for row in response.data}, {"alice", "bob"}
        )
