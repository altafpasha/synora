FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
RUN apk upgrade --no-cache
WORKDIR /app
COPY package*.json ./
RUN NODE_OPTIONS="--max-old-space-size=384" npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY src ./src
RUN mkdir -p /app/data && chown -R node:node /app/data
ENV NODE_ENV=production
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD ["node", "-e", "fetch('http://127.0.0.1:3000/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]
USER node
CMD ["node", "src/index.js"]
