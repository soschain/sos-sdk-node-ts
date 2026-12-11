# Staff provisioning and recipient installation

`sos-sdk-node-ts/workforce-client` exports `WorkforceClient`,
`WorkforceSubmitError` and `WorkforceSeatOfferRequiredError`.

The trusted BFF constructs the client from a previously opened profile and its
registered communication wallet. Use the existing verified encrypted-response
adapter with keys resolved from the configured gateway. The adapter's signing
identity and the response envelope issuer are separate configuration:

| Operation | Expected envelope issuer |
| --- | --- |
| Employee creation | Configured tenant identifier URN |
| License issue and Token exchange | Configured provider DID |
| Device DCR | Explicit configured `dcrResponseIssuer` host DID |

Every encrypted result must also address the original caller and retain the
request thread. No returned field selects the signing key or expected issuer.
Individual registration uses the same internal transport while retaining its
existing narrower issuer policy.

`provisionEmployee` accepts an explicit operation UUID, one Antifraud
`ActorContactInput` and one canonical occupation/role. It creates or resolves the
Employee first, checks the returned contact, role, UUID and actor alias, then
requests a seat for that exact returned Employee. A returned seat must repeat
the contact, role and Employee binding. An actual no-seat Offer throws
`WorkforceSeatOfferRequiredError` with the Offer ID and receipt: commercial
payment and Order confirmation remain an explicit controller workflow.
The current role validator is the SOS healthcare/emergency catalog. The host
keeps the sector-specific role filter and GW policy; this client does not
establish a general Antifraud workforce catalog for education or other sectors.

The client's explicit `transportProfile` is `registered-didcomm-encrypted` for
controller staff administration and `pre-dcr-didcomm-encrypted` for recipient
installation. The latter cannot provision staff, even if an untrusted caller
supplies a controller client ID. There is no automatic JSON fallback.
Only registered administration requires the authoritative `tenantIssuer`;
recipient installation obtains its provider/route from the persisted grant
and does not supply or invent a tenant issuer URN.

For the new installation, import the existing
`sos-sdk-node-ts/organization-registration-wallet` and explicitly use
`packBootstrapForRecipientWithContext`. It signs and encrypts using that
installation's provisioned pair and embeds only its actual public signing JWK.
Registered packing remains unchanged and omits the embedded JWK. The gateway
uses the bootstrap key as possession proof only; verified bearer and activation
credential remain separate requirements.

`enrollEmployeeDevice` accepts the persisted SOS activation routing grant, the
BFF-selected verified contact, activation credential and installation's public
keys. It checks contact, route, provider, actor/role and grant expiry before
Token exchange, then sends Device DCR with the returned initial-access token.
Recipient enrollment never calls Employee mutation and never uses the creating
controller's registered client ID. The gateway validates the actual activation
credential, employee assignment, licensed role and bounded device allowance.
The BFF owns profile persistence, PIN protection and one-use installation
redemption. No local grant or successful HTTP orchestration establishes those
postconditions by itself. Existing registered wallet keys are never rotated.
Existing communication-pair and three-key actor/communication inputs retain
their compatibility path. Full professional enrollment retains the original
five DCR keys selected from six purpose-separated custody descriptors:

| Scope | Purpose | Algorithm | Sent to DCR |
| --- | --- | --- | --- |
| Profile | Actor signing | ES384/P-384 | Yes |
| Profile | Document at rest | ML-KEM-768 | No |
| Runtime | OpenID ID-token signing | ES384/P-384 | Yes |
| Runtime | VP-token signing | ES384/P-384 | Yes |
| Runtime | Communication signing | ML-DSA-44 | Yes |
| Runtime | Communication encryption | ML-KEM-768 | Yes |

For the five-key input, pass the trusted helper's `enrollmentKeyDescriptors`.
Every purpose/scope must match its exact public material and key ID; descriptor
labels from a caller do not establish ownership or authority. Duplicate key
IDs, private/symmetric material and unknown purposes are rejected. The document
key stays local. Managed professional VP signing uses the distinct runtime
VP-token key, never the profile actor key. Merely storing public keys proves no
evidence signature or evidence-attestation authority.
Redirect URIs require HTTPS by default. A trusted host can explicitly set
`allowLoopbackRedirectUris: true` for its local portal callbacks. This permits
HTTP only on `localhost`, `127.0.0.1` and `[::1]`, retaining the configured ports
and paths. Credentials, fragments and remote HTTP remain rejected. The SDK
does not infer this opt-in from environment variables or an execution mode.

The focused loopback tests prove request/receipt orchestration and rejection
propagation. Retained cryptographic tests exercise actual signed/encrypted
response verification. A connected portal-to-GW journey, durable profile
readback and ledger acceptance are additional integration gates.

## Choose the controller signing path

### Reopen a registered wallet

Use an authenticated BFF account, its existing protected profile, the verified
contact from login and a fresh Bearer token accepted by the gateway. The BFF's
`readUnlockedProfile` adapter checks profile ownership and unlocks the stored
wallet material using the authorized PIN or session flow. See
[Server profile protection](SERVER_PROFILE_PROTECTION.md).

```ts
import { openRegisteredWorkforceController } from 'sos-sdk-node-ts/workforce-client';

const workforce = await openRegisteredWorkforceController(
  { gatewayBaseUrl, readUnlockedProfile },
  { ownerId, profileId, verifiedContact, bearerToken },
);
const employees = await workforce.searchEmployees();
```

`gatewayBaseUrl` selects the registered gateway. `ownerId` and `profileId` select
the existing server-owned profile. Set `verifiedContact` from the identity
verified by the BFF and `bearerToken` from its trusted login. The helper checks
the registration binding and reconstructs the registered wallet and transport
from the unlocked profile.

### Sign a controller Bearer with an external KMS

Use the compact controller presentation only for routes configured to accept
that Bearer. Take `registeredControllerDid` from the registered actor profile,
or derive it with `buildOrganizationEmployeeDidWeb` from
`antifraud-data-utils-ts/organization-identity` using the registered tenant DID,
verified contact kind and value, and registered role. Use the exact registered
`kid` for that actor. A tenant DID or device DID identifies a different entity.

```ts
import {
  addVCs,
  buildVpTokenCompact,
  createVP,
  prepareForSignature,
} from 'sos-data-utils-ts/vp-token';

const payload = addVCs(createVP({ iss: registeredControllerDid }), routeCredentials);
const prepared = prepareForSignature({ alg: registeredAlgorithm, kid: registeredKid }, payload);
const joseSignature = await signWithKms(Buffer.from(prepared.signingInput, 'ascii'));
const controllerProofBearer = buildVpTokenCompact(
  prepared.encodedHeader,
  prepared.encodedPayload,
  Buffer.from(joseSignature).toString('base64url'),
);
```

`routeCredentials` is the list of existing signed credentials required by the
route, or an empty list when only controller key possession is required.
Supply any route-required audience or challenge when creating the presentation.
`signWithKms` is the BFF's adapter for the already registered signing key
version. It accepts the prepared bytes and returns signature bytes in JOSE
format. An ES256K signer returning DER must convert it to the 64-byte `r || s`
form in that adapter. Use the returned compact JWS as the HTTP Bearer.

For operations that use `WorkforceClient`, supply this Bearer with the existing
registered controller context and verified DIDComm transport adapter. The
external signature covers the Bearer. Request packing and verified response
unpacking still use the registered communication keys. The PIN-based helper
above is for profiles whose wallet material the BFF can unlock.
