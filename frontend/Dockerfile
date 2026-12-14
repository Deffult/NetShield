# NetShield frontend: static files served by nginx, /api proxied to the backend service. NOT BUILT OR RUN (no Docker daemon in the sandbox).
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html /usr/share/nginx/html/index.html
COPY css /usr/share/nginx/html/css
COPY js /usr/share/nginx/html/js
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1/api/v1/health >/dev/null || exit 1
