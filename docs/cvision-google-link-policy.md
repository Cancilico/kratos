# Cancilico invitation-bound Google account linking

The Cancilico build can resolve an OIDC credential conflict by merging a
verified Google credential into an existing identity. The behavior is disabled
unless all of these environment variables are configured:

- `CVISION_KRATOS_LINK_POLICY_ENABLED=true`
- `CVISION_KRATOS_LINK_DECISION_URL` is an absolute HTTPS URL
- `CVISION_KRATOS_LINK_POLICY_TOKEN` is non-empty

The policy fails closed. It considers only the configured `google` provider,
requires Google's `email_verified` claim, rejects service identities, requires
an exact case-insensitive email match, and requires a
`metadata_admin.cvision_google_link_grant` object on the existing identity. It
then asks the configured decision endpoint to validate that grant. Network,
configuration, and response errors retain Kratos's normal conflicting-identity
behavior instead of linking the account.

The backend response must be a strict JSON object with `action` set to `merge`
and `target_identity_id` equal to the conflicting identity UUID. On approval,
Kratos removes the one-time grant and marks the matching email address verified
in the same identity update that persists the Google credential.

The policy token is sent in `X-Kratos-Link-Policy-Token`. The decision endpoint
must not be publicly trusted based on request payload alone; it must authenticate
this token and independently validate the identity and invitation grant.

Build the staging-compatible image with `.docker/Dockerfile-cvision`. Its Debian
runtime matches the CGO builder ABI and retains the shell, `sed`, and `wget`
required by the staging Compose configuration while continuing to run Kratos as
the unprivileged `ory` user.
