from django.contrib.auth import get_user_model
from rest_framework import serializers
from .models import Vulnerability, AttackScenario

User = get_user_model()


class RegisterSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=6)
    email = serializers.EmailField(required=False, allow_blank=True)

    class Meta:
        model = User
        fields = ('id', 'username', 'email', 'password')

    def create(self, validated_data):
        user = User.objects.create_user(
            username=validated_data['username'],
            email=validated_data.get('email', ''),
            password=validated_data['password'],
        )
        return user


class VulnerabilitySerializer(serializers.ModelSerializer):
    class Meta:
        model = Vulnerability
        fields = ('id', 'title', 'category', 'description', 'remediation', 'created_at')


class AttackScenarioSerializer(serializers.ModelSerializer):
    vulnerability_title = serializers.CharField(source='vulnerability.title', read_only=True)
    vulnerability_category = serializers.CharField(source='vulnerability.category', read_only=True)

    class Meta:
        model = AttackScenario
        fields = (
            'id',
            'vulnerability',
            'vulnerability_title',
            'vulnerability_category',
            'name',
            'vulnerable_code_snippet',
            'secure_code_snippet',
            'payload_example',
            'is_active',
        )

    def validate_name(self, value):
        if not value.strip():
            raise serializers.ValidationError('Назва сценарію не може бути порожньою.')
        return value.strip()

    def validate_payload_example(self, value):
        if not value.strip():
            raise serializers.ValidationError('Приклад payload не може бути порожнім.')
        return value

class SimulationRunSerializer(serializers.Serializer):

    scenario_id = serializers.IntegerField(min_value=1)
    is_secure_mode = serializers.BooleanField(default=False)
