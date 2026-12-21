FROM nginxinc/nginx-unprivileged:1.27-alpine

# Salin file web kamu ke dalam container
COPY --chown=101:101 . /usr/share/nginx/html

USER 101

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/ || exit 1
