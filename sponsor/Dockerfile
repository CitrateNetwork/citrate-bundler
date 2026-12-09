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
USER node
CMD ["node", "dist/main.js"]
