# Multi-Stage Rootless Node.js Container Build (Session 7 Isolation Boundary)
FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production

FROM node:22-alpine AS runner
WORKDIR /app

# Run as non-root unprivileged node user
USER node

COPY --chown=node:node --from=builder /app/node_modules ./node_modules
COPY --chown=node:node . .

EXPOSE 3000
ENV NODE_ENV=production

CMD ["node", "server.js"]