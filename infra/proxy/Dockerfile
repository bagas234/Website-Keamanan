FROM nginxinc/nginx-unprivileged:1.27-alpine

COPY 00-waf.conf /etc/nginx/conf.d/00-waf.conf
COPY default.conf /etc/nginx/conf.d/default.conf

USER 101

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- --no-check-certificate https://127.0.0.1:8443/healthz || exit 1
