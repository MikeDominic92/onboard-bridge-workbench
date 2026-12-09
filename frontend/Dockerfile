# syntax=docker/dockerfile:1
# Build context is the repository root (see docker-compose.yml): the bundle imports ../claims.json.
# Stage 1: build the static OnboardBridge bundle.
FROM node:24-alpine AS build
WORKDIR /repo/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY claims.json /repo/claims.json
COPY frontend/ ./
RUN npm run build

# Stage 2: serve the bundle with nginx and proxy /api/ to the FastAPI service.
FROM nginx:1.27-alpine
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /repo/frontend/dist /usr/share/nginx/html
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
