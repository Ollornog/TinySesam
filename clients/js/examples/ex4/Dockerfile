# Example Ex4 (T-105): the Node application of clients/js/examples/ex4 as an image for deploy/ex4.
# Built from the clients/js directory: `docker build -f examples/ex4/Dockerfile clients/js` (the compose file does it).
# Stage 1 builds the client (T-168): its page imports parseAccount, parseAdminAccounts and parseActionReturn as module
# scripts from dist/, the output of `npm run build` with the locked TypeScript. Stage 2 runs the TypeScript sources of
# the server directly (type stripping, Node >= 22.18) and carries only dist/ from stage 1 — no build tools, no
# node_modules: the client has no runtime dependencies.
FROM node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS build
WORKDIR /build
COPY package.json package-lock.json tsconfig.json tsconfig.build.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY src ./src
RUN npm run build

FROM node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY --from=build /build/dist ./dist
COPY examples/ex4 ./examples/ex4
USER node
ENTRYPOINT ["node", "examples/ex4/main.ts"]
