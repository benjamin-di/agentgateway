This deployment branch rebases cleanly onto upstream v1.8.1 with the optional
bounded remote JWKS trust-age change proposed in upstream #4142 and the optional
strict JWT timestamp/maximum-lifetime validation. Upstream #4006 superseded the
previous mcp/auth.rs OAuth challenge carry, leaving only the strict TokenError
description mapping in proxy/mod.rs. Public source qualification and image
publication retain the existing reproducible release contract. The JWT protocol
fixture covers refresh, expiry, RFC 6750 error descriptions, and concurrent calls
against the actual binary. Drop each behavioral carry when a compatible upstream
release contains it.
