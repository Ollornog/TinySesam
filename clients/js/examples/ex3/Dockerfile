# Example Ex3 (T-104): the Node application of clients/js/examples/ex3 as an image for deploy/ex3.
# Built from the clients/js directory: `docker build -f examples/ex3/Dockerfile clients/js` (the compose file does it).
# Node runs the TypeScript sources directly (type stripping, Node >= 22.18); the client has no runtime dependencies.
FROM node:26.14.0-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY examples/ex3 ./examples/ex3
USER node
ENTRYPOINT ["node", "examples/ex3/main.ts"]
