FROM node:24-alpine

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8787
ENV SQLITE_DB_PATH=/app/data/papaorders-central.db

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY auth-crypto.mjs email-service.mjs load-env.mjs pg-store.mjs schema.sql seed-admin.mjs server.mjs sqlite-schema.sql sqlite-store.mjs verify-google-id-token.mjs verify-setup.mjs ./
COPY certs/prod-ca-2021.crt ./certs/prod-ca-2021.crt

RUN mkdir -p /app/data && chown -R node:node /app
USER node

EXPOSE 8787

VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8787) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.mjs"]
