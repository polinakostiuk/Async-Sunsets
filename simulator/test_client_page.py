from django.test import TestCase


class ClientPageTests(TestCase):
    def test_home_page_is_served(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "SecureFlow")
        self.assertContains(response, 'id="scenario-list"')

    def test_unknown_page_returns_404(self):
        self.assertEqual(self.client.get("/no-such-page/").status_code, 404)
