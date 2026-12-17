# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
WORKDIR /src

COPY go.mod ./
COPY *.go ./

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gateway .

FROM alpine:3.20
RUN adduser -D -H -u 10001 appuser
WORKDIR /app

COPY --from=build /out/gateway /app/gateway

USER appuser
EXPOSE 8080
ENTRYPOINT ["/app/gateway"]
