from django.contrib import admin
from django.urls import path, include
from simulator.views import catalog_page, auth_page

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/', include('simulator.urls')),
    path('', catalog_page, name='catalog-page'),
    path('login/', auth_page, name='auth-page'),
]