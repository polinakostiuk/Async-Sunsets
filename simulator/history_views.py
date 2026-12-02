from rest_framework import serializers
from rest_framework.generics import ListAPIView

from simulator.models import SimulationLog
from simulator.permissions import IsAdminUserRole, IsUserRole


class SimulationLogSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source="user.username", read_only=True)
    scenario_name = serializers.CharField(source="scenario.name", read_only=True)
    category = serializers.CharField(
        source="scenario.vulnerability.category", read_only=True
    )

    class Meta:
        model = SimulationLog
        fields = [
            "id",
            "username",
            "scenario",
            "scenario_name",
            "category",
            "is_secure_mode",
            "is_blocked",
            "executed_at",
        ]
        read_only_fields = fields


class SimulationHistoryView(ListAPIView):

    permission_classes = [IsUserRole]
    serializer_class = SimulationLogSerializer

    def get_queryset(self):
        return (
            SimulationLog.objects.filter(user=self.request.user)
            .select_related("user", "scenario__vulnerability")
            .order_by("-executed_at")
        )


class AdminLogsView(ListAPIView):

    permission_classes = [IsAdminUserRole]
    serializer_class = SimulationLogSerializer

    def get_queryset(self):
        return SimulationLog.objects.select_related(
            "user", "scenario__vulnerability"
        ).order_by("-executed_at")
