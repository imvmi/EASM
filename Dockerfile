FROM node:22.14.0-bookworm-slim AS web
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.25.0-bookworm AS app
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /easm ./cmd/easm

FROM golang:1.25.0-bookworm AS tools
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev git make gcc ca-certificates && rm -rf /var/lib/apt/lists/*
ENV GOBIN=/tools
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.8
RUN go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@v1.1.0
RUN go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.2
RUN go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.3
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@v1.7.1
RUN go install github.com/projectdiscovery/tlsx/cmd/tlsx@v1.1.9
RUN git clone --depth 1 --branch v1.0.0 https://github.com/blechschmidt/massdns.git /massdns && make -C /massdns && cp /massdns/bin/massdns /tools/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata libpcap0.8 libcap2-bin nmap=7.93+dfsg1-1 curl chromium fonts-noto-cjk && rm -rf /var/lib/apt/lists/* && useradd -m -u 10001 easm
# The Worker stays non-root. Only the SYN discovery executable receives raw
# packet/capture capabilities; Compose supplies the matching bounding set.
RUN setcap cap_net_raw,cap_net_admin=eip /usr/bin/nmap
WORKDIR /app
COPY --from=app /easm /usr/local/bin/easm
COPY --from=tools /tools/ /usr/local/bin/
COPY --from=web /src/web/dist /app/web/dist
COPY resources /app/resources
RUN mkdir -p /app/data && chown -R easm:easm /app
USER easm
ENV EASM_DATA_DIR=/app/data EASM_WEB_DIR=/app/web/dist EASM_RESOURCES_DIR=/app/resources
ENV EASM_CHROME_PATH=/usr/bin/chromium EASM_CHROME_NO_SANDBOX=true
EXPOSE 8080
ENTRYPOINT ["easm"]
CMD ["-mode", "server"]
