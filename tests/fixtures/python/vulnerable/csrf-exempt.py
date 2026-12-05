from django.views.decorators.csrf import csrf_exempt
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()


@csrf_exempt  # expect: py/csrf-exempt
def webhook(request):
    return None


@csrf.exempt  # expect: py/csrf-exempt
def callback():
    return None
