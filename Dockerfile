# Manuali del condominio: app web + proxy d'uscita (stessa immagine, comandi diversi).
# Immagine base fissata per digest: aggiornare tag e digest insieme.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY requirements.txt /srv/requirements.txt
RUN pip install --root-user-action=ignore --require-hashes --only-binary=:all: -r /srv/requirements.txt \
 && python -c "import anthropic, gunicorn, webauthn, segno" \
 && (pip uninstall -y --root-user-action=ignore pip setuptools wheel || true)
COPY gunicorn.conf.py /srv/
COPY app /srv/app
COPY proxy /srv/proxy
RUN python -c "import compileall,sys; sys.exit(not compileall.compile_dir('/srv', quiet=1, legacy=False))" \
 && find /srv -name __pycache__ -prune -exec rm -rf {} + \
 && useradd --system --uid 10003 --no-create-home --shell /usr/sbin/nologin condominio \
 && chmod -R u=rX,go=rX /srv
WORKDIR /srv
USER 10003:10003
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1/salute',timeout=4).status==200 else 1)"
CMD ["gunicorn", "--config", "/srv/gunicorn.conf.py", "app.web:crea_app()"]
