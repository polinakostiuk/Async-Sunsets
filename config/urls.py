from django.contrib import admin
from django.urls import path, include
from simulator.views import catalog_page, auth_page

from django.views.generic import TemplateView

urlpatterns = [
    path('', TemplateView.as_view(template_name='simulator/index.html'), name='home'),
    path('admin/', admin.site.urls),
    path('api/', include('simulator.urls')),
    path('', catalog_page, name='catalog-page'),
    path('login/', auth_page, name='auth-page'),
]