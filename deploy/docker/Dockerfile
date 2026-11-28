# syntax=docker/dockerfile:1
# One image for every service; TARGET selects the binary. Context: repo root.
FROM node:22-alpine AS dashboard
WORKDIR /src
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY services/go.mod services/go.sum ./
RUN go mod download
COPY services/ ./
ARG TARGET=detector
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app ./cmd/${TARGET}

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
COPY rules /srv/rules
COPY ml/models /srv/models
COPY --from=dashboard /src/dist /srv/dashboard
ENV TS_RULES_DIR=/srv/rules TS_IFOREST=/srv/models/iforest.json TS_DASHBOARD_DIR=/srv/dashboard
USER nonroot:nonroot
ENTRYPOINT ["/app"]
