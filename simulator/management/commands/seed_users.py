from django.core.management.base import BaseCommand
from django.contrib.auth import get_user_model

User = get_user_model()


class Command(BaseCommand):
    help = 'Creates test users for Guest, User, and Admin roles'

    def handle(self, *args, **options):
        users_data = [
            {
                'username': 'guest_user',
                'email': 'guest@secureflow.local',
                'password': 'GuestPassword123!',
                'is_staff': False,
                'is_superuser': False,
                'is_active': True,
            },
            {
                'username': 'regular_user',
                'email': 'user@secureflow.local',
                'password': 'UserPassword123!',
                'is_staff': False,
                'is_superuser': False,
                'is_active': True,
            },
            {
                'username': 'admin_user',
                'email': 'admin@secureflow.local',
                'password': 'AdminPassword123!',
                'is_staff': True,
                'is_superuser': True,
                'is_active': True,
            },
        ]

        for data in users_data:
            user, created = User.objects.get_or_create(
                username=data['username'],
                defaults={
                    'email': data['email'],
                    'is_staff': data['is_staff'],
                    'is_superuser': data['is_superuser'],
                    'is_active': data['is_active'],
                }
            )
            if created:
                user.set_password(data['password'])
                user.save()
                self.stdout.write(self.style.SUCCESS(f"Created user: {data['username']}"))
            else:
                self.stdout.write(self.style.WARNING(f"User already exists: {data['username']}"))