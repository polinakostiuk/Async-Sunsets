from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from rest_framework.test import APIClient

from simulator.models import AttackScenario, SimulationLog, Vulnerability

RUN_URL = "/api/simulations/run/"


class RunSimulationApiTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(username="student", password="pass12345")
        vulnerability = Vulnerability.objects.create(
            title="SQL Injection", category="SQLI", description="d", remediation="r"
        )
        self.scenario = AttackScenario.objects.create(
            vulnerability=vulnerability,
            name="Обхід входу",
            vulnerable_code_snippet="v",
            secure_code_snippet="s",
            payload_example="p",
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    @patch("simulator.simulation_views.send_alert")
    def test_secure_mode_blocks_chain_and_alerts(self, send_alert):
        response = self.client.post(
            RUN_URL, {"scenario_id": self.scenario.id, "is_secure_mode": True}, format="json"
        )
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.data["blocked"])
        self.assertEqual(response.data["blocked_at_step"], 2)
        log = SimulationLog.objects.get(pk=response.data["log_id"])
        self.assertEqual(log.user, self.user)
        self.assertTrue(log.is_blocked)
        self.assertTrue(log.is_secure_mode)
        send_alert.assert_called_once()
        self.assertEqual(send_alert.call_args.args[0], "blocked")

    @patch("simulator.simulation_views.send_alert")
    def test_vulnerable_mode_attack_succeeds_and_alerts_bypass(self, send_alert):
        response = self.client.post(
            RUN_URL, {"scenario_id": self.scenario.id, "is_secure_mode": False}, format="json"
        )
        self.assertEqual(response.status_code, 201)
        self.assertFalse(response.data["blocked"])
        self.assertFalse(SimulationLog.objects.get().is_blocked)
        self.assertEqual(send_alert.call_args.args[0], "bypass")

    @patch("simulator.simulation_views.send_alert")
    def test_unknown_scenario_returns_404(self, send_alert):
        response = self.client.post(RUN_URL, {"scenario_id": 9999}, format="json")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(SimulationLog.objects.count(), 0)
        send_alert.assert_not_called()

    @patch("simulator.simulation_views.send_alert")
    def test_inactive_scenario_returns_404(self, send_alert):
        self.scenario.is_active = False
        self.scenario.save()
        response = self.client.post(RUN_URL, {"scenario_id": self.scenario.id}, format="json")
        self.assertEqual(response.status_code, 404)

    @patch("simulator.simulation_views.send_alert")
    def test_invalid_body_returns_400(self, send_alert):
        response = self.client.post(RUN_URL, {"is_secure_mode": True}, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(SimulationLog.objects.count(), 0)

    @patch("simulator.simulation_views.send_alert")
    def test_request_without_token_returns_401(self, send_alert):
        anonymous = APIClient()
        response = anonymous.post(RUN_URL, {"scenario_id": self.scenario.id}, format="json")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(SimulationLog.objects.count(), 0)
        send_alert.assert_not_called()

    @patch("simulator.simulation_views.send_alert")
    def test_guest_user_returns_403(self, send_alert):
        guest = get_user_model().objects.create_user(username="guest", password="pass12345")
        guest.groups.add(Group.objects.create(name="Guest"))
        client = APIClient()
        client.force_authenticate(user=guest)
        response = client.post(RUN_URL, {"scenario_id": self.scenario.id}, format="json")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(SimulationLog.objects.count(), 0)
        send_alert.assert_not_called()