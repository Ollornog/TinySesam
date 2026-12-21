# Example Ex3 (T-104): the Node application of clients/js/examples/ex3 as an image for deploy/ex3.
# Built from the clients/js directory: `docker build -f examples/ex3/Dockerfile clients/js` (the compose file does it).
# Node runs the TypeScript sources directly (type stripping, Node >= 22.18); the client has no runtime dependencies.
FROM node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY examples/ex3 ./examples/ex3
USER node
ENTRYPOINT ["node", "examples/ex3/main.ts"]
