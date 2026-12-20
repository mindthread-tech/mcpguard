# Consul and Envoy in one image: the Consul dev server and every sidecar
# (`consul connect envoy`, which execs envoy) run from it. The Envoy version
# must be one this Consul release supports.
FROM hashicorp/consul:1.22.7 AS consul

FROM envoyproxy/envoy:v1.35.13
COPY --from=consul /bin/consul /usr/local/bin/consul
# Static busybox, for its wget: verify.sh probes a service's network
# namespace from its sidecar, so the probes work whatever image the service
# itself runs (the mcpguard image has no shell tools).
COPY --from=busybox:1.37.0-musl /bin/busybox /usr/local/bin/busybox
ENTRYPOINT ["consul"]
