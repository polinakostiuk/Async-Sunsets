from django.test import TestCase


class SandboxPageTests(TestCase):
    def test_sandbox_page_is_served(self):
        response = self.client.get("/sandbox/")
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "simulator/sandbox.html")
        self.assertContains(response, 'id="run-btn"')
        self.assertContains(response, "/api/simulations/run/")

    def test_unknown_sandbox_path_returns_404(self):
        self.assertEqual(self.client.get("/sandbox/unknown/").status_code, 404)


class SandboxHistoryPanelTests(TestCase):
    def test_page_contains_history_and_admin_panels(self):
        response = self.client.get("/sandbox/")
        self.assertContains(response, 'id="history-body"')
        self.assertContains(response, 'id="admin-logs-body"')
        self.assertContains(response, "/api/simulations/history/")
        self.assertContains(response, "/api/admin/logs/")

    def test_history_api_requires_login(self):
        self.assertEqual(self.client.get("/api/simulations/history/").status_code, 401)
