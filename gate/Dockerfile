# citrate-bundler gate — auth + rate-limit + paymaster-precheck +
# metrics sidecar (EW-S1 WP-4 slice B). Sits between Caddy and the
# eth-infinitism bundler on the compose network.
# Node 24 (OpenSSL 3.5) is required for the X25519MLKEM768 TLS group the gate
# requires on its chain RPC hop.

FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force
COPY --from=build /app/dist ./dist
EXPOSE 3001
USER node
CMD ["node", "dist/server.js"]
