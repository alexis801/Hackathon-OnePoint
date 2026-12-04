FROM node:20 AS build
WORKDIR /app
RUN npm ci

FROM node:20-alpine
COPY --from=build /app /app
USER node
CMD ["node", "/app/server.js"]
