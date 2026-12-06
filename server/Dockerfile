FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN NODE_OPTIONS="--max-old-space-size=384" npm install --omit=dev --no-audit --no-fund && npm cache clean --force
COPY src ./src
RUN mkdir -p /app/data && chown -R node:node /app/data
ENV NODE_ENV=production
EXPOSE 3000
USER node
CMD ["npm", "start"]
