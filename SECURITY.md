# Security policy

FraudLens is an educational prototype and must not be connected to production card-payment systems or sensitive production data.

The current Flask interface and single-event REST scoring API are local-only demonstrations. They do not provide authentication, authorization, CSRF protection, rate limits, tenant isolation, encrypted evidence storage, production-grade upload scanning, durable distributed messaging, or complete retention controls. Do not expose the development server or API to the public internet.

Do not submit payment card numbers, CVV/CVC, PINs, magnetic-stripe data, authentication credentials, or unnecessary personal information. Use anonymized and appropriately licensed data only.

For a portfolio demonstration, report security limitations explicitly. Before any shared environment, complete a threat model and security review, add identity and role controls, protect state-changing requests, migrate to a managed database with encryption and migrations, and define audit and retention policies.
