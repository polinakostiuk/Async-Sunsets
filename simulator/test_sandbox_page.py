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
