# Issuer / processor sandbox integration

## Status

FraudLens includes a generic HTTPS + mutual-TLS feature provider and an Ed25519-signed response verifier. The OpenAPI document in `docs/contracts/issuer-feature-provider.openapi.yaml` is the partner-facing contract for that adapter.

This is an application-defined integration contract. It does not mean a bank, card network or payment processor already exposes this endpoint. A real sandbox connection remains unverified until a provider supplies its endpoint, credentials, certificates, signing key and approved field semantics.

## Partner prerequisites

The issuer or processor integration owner must provide:

- A sandbox HTTPS base URL and a service token with read-only access to the requested tenant / producer transaction feature endpoint.
- A client certificate and private key for mTLS, plus the CA certificate used to validate the issuer server certificate. The client certificate must be currently valid, include the TLS clientAuth EKU and match the mounted private key; the issuer CA file must contain a currently valid CA certificate.
- An Ed25519 response-verification public key and stable key ID, exchanged through an authenticated channel.
- A stable source-system identifier and a supported schema version.
- A mapping from the deployed FraudLens model feature names to numeric paths below `facts`.
- A known synthetic sandbox transaction whose tenant, producer, transaction ID, event timestamp and schema version can be supplied to the smoke test.

Do not use live cardholder data. Use synthetic or provider-approved sandbox records only.

## FraudLens configuration

Configure the variables in the deployment secret manager, not in Git:

```text
FRAUDLENS_FEATURE_PROVIDER=fraudlens.feature_provider:create_issuer_feature_provider
FRAUDLENS_ISSUER_API_BASE_URL=https://<issuer-sandbox-host>
FRAUDLENS_ISSUER_API_TOKEN=<read-only-service-token>
FRAUDLENS_ISSUER_SOURCE_SYSTEM=<stable-provider-id>
FRAUDLENS_ISSUER_RESPONSE_PUBLIC_KEY_FILE=/run/secrets/issuer-response-ed25519.pem
FRAUDLENS_ISSUER_RESPONSE_KEY_ID=<issuer-key-id>
FRAUDLENS_ISSUER_FEATURE_MAP_JSON=<approved-feature-map-json>
FRAUDLENS_ISSUER_CLIENT_CERT_FILE=/run/secrets/fraudlens-client.crt
FRAUDLENS_ISSUER_CLIENT_KEY_FILE=/run/secrets/fraudlens-client.key
FRAUDLENS_ISSUER_CA_FILE=/run/secrets/issuer-ca.pem
FRAUDLENS_ISSUER_API_TIMEOUT_SECONDS=5
FRAUDLENS_ISSUER_CIRCUIT_FAILURE_THRESHOLD=5
FRAUDLENS_ISSUER_CIRCUIT_RESET_TIMEOUT_SECONDS=30
```

The issuer adapter includes a thread-safe, per-process circuit breaker. It opens after the configured number of transport failures, HTTP 429 responses or HTTP 5xx responses. After the reset timeout, one request is allowed as a half-open recovery probe. A successful HTTP response closes the breaker; another availability failure reopens it. Client-side HTTP 4xx responses do not count as availability failures. The breaker fails closed for feature enrichment: it does not substitute untrusted caller facts or stale cached features.

The breaker is local to each application process. It is not a distributed circuit breaker, and each Gunicorn worker maintains independent state. The provider's default HTTP transport uses a separate `requests.Session` per worker thread, with a bounded one-connection HTTPS pool per thread and retries disabled. This avoids sharing mutable Session state across request threads while allowing keep-alive reuse within a thread. Call `provider.close()` during orderly worker shutdown, after in-flight feature requests have drained; the provider also supports a context-manager lifecycle for short-lived tasks. Broker circuit breaking, cross-worker coordination and deployment-level outage/recovery testing remain outstanding.

The feature-map keys must equal the deployed model bundle's feature schema exactly. Values must be safe dotted paths beneath `facts.`; values ultimately mapped into model inputs must be finite numbers. Do not map PAN, CVV, PIN, track data, authentication secrets or other prohibited sensitive fields.

For a production environment, the smoke test loads the model bundle with Ed25519 signature verification before attempting the issuer request. For a local sandbox environment, it loads the configured local model bundle without requiring a production signature.

## Read-only live smoke test

Run this from the same deployment environment and secret mount used by the FraudLens web/worker services. Supply an approved synthetic sandbox transaction and its exact event timestamp:

```powershell
fraudlens issuer-smoke-test `
  --tenant-id 12 `
  --producer-id <producer-public-id> `
  --transaction-id <sandbox-transaction-id> `
  --event-time 2027-01-02T09:00:00Z `
  --schema-version issuer-v1
```

The command performs one GET request. It does not score, persist, authorize, decline, reverse or otherwise mutate a transaction. It checks:

1. The configured model bundle loads; in production its Ed25519 signature is verified.
2. The issuer feature-map names exactly match the model bundle feature schema.
3. The requested issuer schema version exactly matches the version embedded in the model bundle.
4. The HTTPS request uses the configured client certificate, private key and CA trust file, with redirects disabled and bounded timeouts.
5. The issuer returns HTTP 200 with a bounded JSON response (maximum 1 MiB and 32 nested levels).
6. The Ed25519 signature, key ID, source-system identity, tenant, producer, transaction, event timestamp, schema version and signature freshness all verify.
7. The resulting feature vector is finite, numeric and complete, with verified source-lineage metadata.

A successful report lists the source record reference, source version, signing key ID and feature names. It deliberately does not print feature values, the service token or certificate/private-key contents. The command exits non-zero on any failed check.

## Acceptance criteria before production enablement

- [ ] Provider security owner approves the API contract and read-only scope.
- [ ] mTLS trust, certificate expiry monitoring and certificate/key rotation procedure are validated.
- [ ] Ed25519 public key and key ID are verified out-of-band; signing-key rotation is rehearsed.
- [ ] Feature mapping is reviewed against provider definitions, units, null semantics, event-time semantics and model training data.
- [ ] The live sandbox smoke test passes with a signed synthetic transaction.
- [ ] Negative tests cover wrong key ID, invalid signature, stale signature, identity mismatch, schema mismatch, replayed source record, duplicate JSON keys and oversized response.
- [ ] Training-serving parity is independently checked against a provider-approved golden dataset.
- [ ] Network egress is restricted so the adapter can reach only the approved issuer endpoint.
- [ ] Provider rate limits, timeout/retry behavior, outage handling, data retention and incident escalation are documented.
- [ ] Issuer/processor owner and FraudLens model-risk owner sign off before any production traffic.

A successful smoke test validates the transport and contract for one sandbox record. It does not prove population-level data quality, model performance, production resilience or regulatory compliance.
