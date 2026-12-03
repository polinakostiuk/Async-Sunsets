from django.contrib import admin
from django.urls import path, include
from simulator.views import catalog_page, auth_page

from simulator.views import sandbox_page

urlpatterns = [
    path('sandbox/', sandbox_page, name='sandbox'),
    path('admin/', admin.site.urls),
    path('api/', include('simulator.urls')),
    path('', catalog_page, name='catalog-page'),
    path('login/', auth_page, name='auth-page'),
]