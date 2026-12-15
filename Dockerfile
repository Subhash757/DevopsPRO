FROM nginx:1.27.5-alpine

# Apply latest Alpine security patches to minimize container CVEs
RUN apk upgrade --no-cache

# Remove default Nginx static content
RUN rm -rf /usr/share/nginx/html/*

# Copy dashboard frontend and reports folder
COPY app/index.html /usr/share/nginx/html/index.html
COPY app/style.css /usr/share/nginx/html/style.css
COPY app/app.js /usr/share/nginx/html/app.js
COPY reports/ /usr/share/nginx/html/reports/

# Copy hardened Nginx server configuration
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1/health || exit 1

CMD ["nginx", "-g", "daemon off;"]
