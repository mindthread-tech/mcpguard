# Consul dev server for the mcpguard demo. Services are registered on this
# one agent; each sidecar runs `consul connect envoy -sidecar-for <name>`
# against it. Addresses are the fixed IPs from compose.yaml, because Envoy
# endpoints must be IPs.

connect {
  enabled = true
}

config_entries {
  bootstrap = [
    {
      # Deny by default: without ACLs Consul would otherwise allow every pair.
      kind    = "service-intentions"
      name    = "*"
      sources = [{ name = "*", action = "deny" }]
    },
    {
      # The one allowed path through the mesh.
      kind    = "service-intentions"
      name    = "upstream"
      sources = [{ name = "guard", action = "allow" }]
    },
  ]
}

services = [
  {
    name    = "upstream"
    address = "10.47.11.11"
    port    = 9001 # only on 127.0.0.1 inside its namespace; the sidecar forwards there
    connect {
      sidecar_service {
        address = "10.47.11.11"
        port    = 21000
      }
    }
  },
  {
    name    = "guard"
    address = "10.47.11.12"
    port    = 8080
    connect {
      sidecar_service {
        address = "10.47.11.12"
        port    = 21000
        proxy {
          upstreams = [{ destination_name = "upstream", local_bind_port = 9101 }]
        }
      }
    }
  },
  {
    # Same sidecar setup as guard, but no intention: the mesh must refuse it.
    name    = "rogue"
    address = "10.47.11.13"
    port    = 8080
    connect {
      sidecar_service {
        address = "10.47.11.13"
        port    = 21000
        proxy {
          upstreams = [{ destination_name = "upstream", local_bind_port = 9101 }]
        }
      }
    }
  },
]
