from django.core.management import call_command
from django.test import TestCase

from simulator.models import AttackScenario, Vulnerability


class SeedScenariosTests(TestCase):
    def test_creates_one_scenario_per_category(self):
        call_command("seed_scenarios", verbosity=0)
        self.assertEqual(Vulnerability.objects.count(), 3)
        self.assertEqual(AttackScenario.objects.count(), 3)
        categories = set(Vulnerability.objects.values_list("category", flat=True))
        self.assertEqual(categories, {"SQLI", "XSS", "BAC"})

    def test_is_idempotent(self):
        call_command("seed_scenarios", verbosity=0)
        call_command("seed_scenarios", verbosity=0)
        self.assertEqual(Vulnerability.objects.count(), 3)
        self.assertEqual(AttackScenario.objects.count(), 3)

    def test_scenarios_have_both_code_versions(self):
        call_command("seed_scenarios", verbosity=0)
        for scenario in AttackScenario.objects.all():
            self.assertTrue(scenario.vulnerable_code_snippet)
            self.assertTrue(scenario.secure_code_snippet)
            self.assertTrue(scenario.is_active)