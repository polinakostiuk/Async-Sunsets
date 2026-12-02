from django.shortcuts import get_object_or_404
from rest_framework import status
from simulator.permissions import IsUserRole
from rest_framework.response import Response
from rest_framework.views import APIView

from alerts.discord_notifier import send_alert
from simulator.engine import run_simulation
from simulator.models import AttackScenario, SimulationLog
from simulator.serializers import SimulationRunSerializer


class RunSimulationView(APIView):

    permission_classes = [IsUserRole]

    def post(self, request):
        serializer = SimulationRunSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        scenario = get_object_or_404(
            AttackScenario.objects.select_related("vulnerability"),
            pk=serializer.validated_data["scenario_id"],
            is_active=True,
        )
        is_secure_mode = serializer.validated_data["is_secure_mode"]
        result = run_simulation(scenario.vulnerability.category, is_secure_mode)

        log = SimulationLog.objects.create(
            user=request.user,
            scenario=scenario,
            is_secure_mode=is_secure_mode,
            is_blocked=result["blocked"],
        )

        self._notify(scenario, result)

        return Response(
            {
                "log_id": log.id,
                "scenario": scenario.name,
                "category": scenario.vulnerability.category,
                "is_secure_mode": is_secure_mode,
                **result,
            },
            status=status.HTTP_201_CREATED,
        )

    @staticmethod
    def _notify(scenario, result):
        if result["blocked"]:
            blocked_step = result["steps"][result["blocked_at_step"] - 1]["name"]
            send_alert(
                "blocked",
                attack=scenario.name,
                step=blocked_step,
                details=f"Захист: {result['defense']}",
            )
        else:
            send_alert(
                "bypass",
                attack=scenario.name,
                step=result["steps"][-1]["name"],
                details="Захисту не було ввімкнено, атака пройшла всі кроки",
            )