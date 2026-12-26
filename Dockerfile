FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=1.0.0" -o /out/unhack ./cmd/unhack

FROM scratch
COPY --from=build /out/unhack /unhack
USER 65532:65532
ENTRYPOINT ["/unhack"]
CMD ["demo"]
