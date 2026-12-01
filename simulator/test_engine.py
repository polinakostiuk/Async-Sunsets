from django.test import SimpleTestCase

from simulator.engine import ATTACK_CHAINS, run_simulation


class RunSimulationTests(SimpleTestCase):
    def test_vulnerable_mode_all_steps_pass(self):
        for category in ATTACK_CHAINS:
            result = run_simulation(category, is_secure_mode=False)
            self.assertFalse(result["blocked"])
            self.assertIsNone(result["blocked_at_step"])
            self.assertIsNone(result["defense"])
            self.assertTrue(all(s["status"] == "passed" for s in result["steps"]))

    def test_secure_mode_breaks_chain_at_defense_step(self):
        result = run_simulation("SQLI", is_secure_mode=True)
        self.assertTrue(result["blocked"])
        self.assertEqual(result["blocked_at_step"], 2)
        self.assertEqual(
            [s["status"] for s in result["steps"]],
            ["passed", "blocked", "skipped", "skipped"],
        )
        self.assertEqual(result["defense"], "Параметризовані запити")

    def test_every_category_is_blocked_in_secure_mode(self):
        for category in ATTACK_CHAINS:
            result = run_simulation(category, is_secure_mode=True)
            self.assertTrue(result["blocked"])
            self.assertEqual(
                sum(1 for s in result["steps"] if s["status"] == "blocked"), 1
            )

    def test_unknown_category_raises(self):
        with self.assertRaises(ValueError):
            run_simulation("NOPE", is_secure_mode=True)