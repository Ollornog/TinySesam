# Example Ex3 (T-104): the Node application of clients/js/examples/ex3 as an image for deploy/ex3.
# Built from the clients/js directory: `docker build -f examples/ex3/Dockerfile clients/js` (the compose file does it).
# Node runs the TypeScript sources directly (type stripping, Node >= 22.18); the client has no runtime dependencies.
FROM node:26.14.0-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY examples/ex3 ./examples/ex3
USER node
ENTRYPOINT ["node", "examples/ex3/main.ts"]
