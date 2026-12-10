# citrate-bundler paymaster sponsor: signs sponsorships for the TOK1B block-0
# Tok1bVerifyingPaymaster with the ML-DSA-65 sponsor key (see ../DEPLOY.md
# "Paymaster sponsorship service"). Node 24 (OpenSSL 3.5) is required for
# ML-DSA-65 and the X25519MLKEM768 TLS group; the service refuses to start
# without them.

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
EXPOSE 3002
# CUT-339: never the image `node` user (uid 1000, shared with the gate and the bundler) nor root.
# Compose runs the service as the host's citrate-sponsor user (SPONSOR_UID:SPONSOR_GID), which owns
# the 0400 key files; this numeric default only keeps a bare `docker run` off uid 1000 and root.
USER 10001:10001
CMD ["node", "dist/main.js"]
