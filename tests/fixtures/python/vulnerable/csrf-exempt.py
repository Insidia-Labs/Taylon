from django.urls import path
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()


@csrf_exempt  # expect: py/csrf-exempt
def webhook(request):
    return None


@csrf.exempt  # expect: py/csrf-exempt
def callback():
    return None


@method_decorator(csrf_exempt, name="dispatch")  # expect: py/csrf-exempt
class HookView(View):
    pass


urlpatterns = [path("hook/", csrf_exempt(webhook))]  # expect: py/csrf-exempt
