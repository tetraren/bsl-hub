FROM golang:1.27-alpine AS builder
RUN apk add --no-cache ca-certificates
WORKDIR /src/hub
COPY src/hub/go.mod src/hub/go.sum ./
RUN go mod download
COPY src/hub/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -mod=readonly -trimpath -ldflags "-s -w" -o /out/hub .

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/hub /hub
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/hub"]
