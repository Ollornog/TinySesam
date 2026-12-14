# Example Ex3 (T-104): the Node application of clients/js/examples/ex3 as an image for deploy/ex3.
# Built from the clients/js directory: `docker build -f examples/ex3/Dockerfile clients/js` (the compose file does it).
# Node runs the TypeScript sources directly (type stripping, Node >= 22.18); the client has no runtime dependencies.
FROM node:26.15.0-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY examples/ex3 ./examples/ex3
USER node
ENTRYPOINT ["node", "examples/ex3/main.ts"]
