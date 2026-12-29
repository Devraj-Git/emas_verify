FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=core.settings.production

WORKDIR /app

RUN adduser --disabled-password --gecos "" appuser

COPY requirements/base.txt requirements/prod.txt /app/requirements/
RUN pip install --no-cache-dir -r requirements/prod.txt

COPY . /app
RUN mkdir -p /app/privatefiles /app/staticfiles && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/')" || exit 1

CMD ["gunicorn", "core.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "3", "--access-logfile", "-"]
