from django.urls import path

from . import views

urlpatterns = [
    path("apiss", views.endpoint, name="apiss"),
]
