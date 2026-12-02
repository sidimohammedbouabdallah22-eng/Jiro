FROM golang:1.27.3-alpine3.24@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
COPY third_party/coraza/ third_party/coraza/
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY ui/ ui/
RUN go build -trimpath -o /out/waf-server ./cmd/waf-server && \
    go build -trimpath -o /out/waf-admin ./cmd/waf-admin && \
    go build -trimpath -o /out/event-collector ./cmd/event-collector

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
LABEL org.opencontainers.image.title="Jiro" \
      org.opencontainers.image.source="https://github.com/sidimohammedbouabdallah22-eng/Jiro" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN addgroup -S -g 10001 jiro && adduser -S -D -H -u 10001 -G jiro jiro && \
    mkdir -p /var/lib/jiro /usr/share/licenses/jiro && \
    touch /var/lib/jiro/.volume && \
    chown -R 10001:10001 /var/lib/jiro && chmod 0700 /var/lib/jiro
COPY --from=build /out/ /usr/local/bin/
COPY --from=build /usr/local/go/LICENSE /usr/share/licenses/jiro/Go-LICENSE
COPY LICENSE NOTICE /usr/share/licenses/jiro/
COPY THIRD_PARTY_LICENSES/ /usr/share/licenses/jiro/third-party/
COPY third_party/coraza/LICENSE /usr/share/licenses/jiro/Coraza-LICENSE
COPY deploy/compose/demo-policy.json /etc/jiro/demo-policy.json
COPY --chmod=0555 deploy/compose/entrypoint.sh /usr/local/bin/jiro-entrypoint
USER 10001:10001
WORKDIR /var/lib/jiro
VOLUME ["/var/lib/jiro"]
ENTRYPOINT ["/usr/local/bin/jiro-entrypoint"]
CMD ["-config=/var/lib/jiro/policy.json", "-admin-token-file=/var/lib/jiro/admin-token"]
