# sos-sdk-node-ts

Organization clinical document SHC issuance, verification and separate
post-quantum companion proofs are documented in
[`docs/CLINICAL_DOCUMENT_HEALTH_CARDS.md`](docs/CLINICAL_DOCUMENT_HEALTH_CARDS.md).

Copyright 2026 Connecting Solution & Applications Ltd.
Licensed under the Apache License, Version 2.0; see [`NOTICE`](NOTICE).

## Public source history

The public repository begins from a clean 2026 source snapshot. The retained
[`CHANGELOG.md`](CHANGELOG.md) records package releases without republishing
the former Git push history.

Accepted Encounter handover persistence and future channel-audience
reconciliation are documented in
[`docs/ENCOUNTER_TRANSFER_AUDIENCE_PERSISTENCE.md`](docs/ENCOUNTER_TRANSFER_AUDIENCE_PERSISTENCE.md).
## Blocking local-first SDK release

The canonical contract is [`SDK_LAYERING.md`](https://github.com/soschain/sos-data-utils-ts/blob/main/docs/SDK_LAYERING.md). Its
indivisible order is **local packages -> full local test matrix -> merge every
validated branch to `main` -> publish bottom-up -> install exact registry
versions and commit lockfiles on `main` -> staging**. Never publish to discover
deterministic failures and never commit a local package reference. Staging
begins only after exact registry packages are installed and verified.


Product-neutral Node adapters for trusted SOSCHAIN runtimes.

### Exporting a verified invoice as FHIR

CH Personal and CH Professional can use `createAuthorizedFhirInvoiceExport`
as a same-origin GET handler. Send the opaque invoice reference as `invoice`,
the signed manifest content identifier as `version` and the desired FHIR
release as `fhirVersion` (`4.0` for R4 or `5.0` for R5).

Supply a server-owned `resolveInvoice` that checks the current session,
subject and permission to export the invoice as FHIR. It retrieves the
canonical claims for that exact signed version. Compose `readVerifiedPdf`
with the Antifraud SDK's `createVerifiedInvoicePdfRoute` and its signed-in
holder or delegated professional resolver. Supply `buildDocumentBackedInvoiceCollection` from
FHIR Data Utils as `buildCollection`. The export checks the recovered PDF
against the bound content identifier and rechecks the selected invoice.

The unsigned FHIR collection links to an authorized PDF URL pinned to the
signed version. It identifies the exporting portal in Provenance and
keeps the clinic's signature on the original evidence. The portal uses
`application/fhir+json` with the release's `fhirVersion` parameter.
[FHIR R4 HTTP](https://hl7.org/fhir/R4/http.html) · [FHIR R5 HTTP](https://hl7.org/fhir/R5/http.html)

### Linked-device heart rate

Use this Node adapter after the server resolves the registered FHIR R4
custodian and verifies the current read grant for the assigned responder,
incident, patient and linked device. Use the custodian-specific access token
and its own Patient and Device IDs. Keep those inputs on the server.

```ts
import { LinkedDeviceHeartRateSource } from 'sos-sdk-node-ts/linked-device-heart-rate'

const source = new LinkedDeviceHeartRateSource({ fhirBaseUrl: configuredCustodianBaseUrl })
const sample = await source.readLatest({
  accessToken: verifiedGrant.custodianAccessToken,
  patientId: linkedDevice.custodianPatientId,
  deviceId: linkedDevice.custodianDeviceId,
  measuredSince: verifiedGrant.earliestAllowedMeasurement,
})
```

The adapter requests one latest heart-rate Observation within the allowed
time window and returns its canonical claims graph. An empty result or an
Observation with an absent value returns `undefined`. The adapter rejects
foreign patient or device references, invalid measurements and redirects.
Each call needs current authorisation from the caller. The caller uses the
sample time when deciding whether to show the value as current or delayed.
[FHIR R4 Observation](https://hl7.org/fhir/R4/observation.html).

Individual registration, verified encrypted responses and recovery of existing
registered communication keys are documented in
[`docs/INDIVIDUAL_REGISTRATION.md`](docs/INDIVIDUAL_REGISTRATION.md).
Host-selected custody adapters are described in
[`docs/PROFILE_SEALING.md`](docs/PROFILE_SEALING.md).
Configured gateway communication-key resolution is documented in
[`docs/REGISTERED_DID_KEYS.md`](docs/REGISTERED_DID_KEYS.md).
Public agreement-key resolution, including its explicit local-test transport,
is documented in [`docs/DID_WEB_KEY_AGREEMENT.md`](docs/DID_WEB_KEY_AGREEMENT.md).
Secure controller catalogue publication is documented in
[`docs/CATALOGUE_PUBLICATION.md`](docs/CATALOGUE_PUBLICATION.md).
Staff provisioning and recipient installation contracts are documented in
[`docs/WORKFORCE_CLIENT.md`](docs/WORKFORCE_CLIENT.md).
The shared pre-DCR transport below controller/employee admission is described in
[`docs/DEVICE_ENROLLMENT.md`](docs/DEVICE_ENROLLMENT.md).
Validated registered inventory, licence commerce and lifecycle transport are
described in [`docs/WORKFORCE_ADMINISTRATION.md`](docs/WORKFORCE_ADMINISTRATION.md).
Organization bootstrap response authentication and configured signing-key custody
are documented in
[`docs/ORGANIZATION_RESPONSE_AUTHENTICATION.md`](docs/ORGANIZATION_RESPONSE_AUTHENTICATION.md).
The existing purpose-separated profile keys and PIN/host protection are described
in [`docs/SERVER_PROFILE_CUSTODY_KEYS.md`](docs/SERVER_PROFILE_CUSTODY_KEYS.md)
and [`docs/SERVER_PROFILE_PROTECTION.md`](docs/SERVER_PROFILE_PROTECTION.md).
Controller recovery coordination and its atomic host boundary are described in
[`docs/PROFILE_RECOVERY.md`](docs/PROFILE_RECOVERY.md).
For controller-owned pending document custody and protected downloads, see
[`docs/CONTROLLER_IDENTITY_EVIDENCE.md`](docs/CONTROLLER_IDENTITY_EVIDENCE.md).
For transactional custody sessions and authorized PIN rewrap, see
[`docs/REGISTERED_PROFILE_SESSIONS.md`](docs/REGISTERED_PROFILE_SESSIONS.md).
For one signature through an existing admitted profile session, see
[`docs/STORED_PROFILE_SIGNING.md`](docs/STORED_PROFILE_SIGNING.md).
For an employee's recorded identity when proposing draft permissions, see
[`docs/REGISTERED_EMPLOYEE_DRAFT_REQUESTER.md`](docs/REGISTERED_EMPLOYEE_DRAFT_REQUESTER.md).
For registered individual-controller discovery and SMART subject selection, see
[`docs/REGISTERED_PROFILE_ACCESS.md`](docs/REGISTERED_PROFILE_ACCESS.md).

## Registered appointment reservations

`RegisteredAppointmentReservationClient` sends centre proposals and time
changes through the organization’s signed, encrypted `Appointment/_reserve`
operation. Open the registered employee wallet in the BFF and derive the
organization route, actor and registered client from that profile. Resolve the
recipient from the selected card. The Gateway checks the employee’s current
scheduling grant and the recipient’s provider index, then derives the time
from the stored Slot and commits the reservation.

`readReservation` reloads the committed Appointment and reservation revision
through organization search. To move it, send the same appointment identifier,
the previously recorded Slot and the current revision. Gateway authorization
and active capacity are evaluated again when the move is submitted.

`listOfferCalendars` matches active Schedules to published Services and Places.
`listOfferSlots` searches one calendar and verifies the returned slots are
future, free and on that schedule. `listReservations` reads the managed
Appointments for the selected registered recipient within the employee's
organization.

## BFF-owned synthetic Demo exchange

The candidate `sos-sdk-node-ts/portal-care-vault` subpath prepares shared
Appointment, Encounter and Task persistence behind the same transactional
vault. It reuses `tasks-core-node-ts` rather than introducing another scheduler.
The owning BFF must inject current subject/section authorization; the SDK
callback is not authorization evidence by itself. Peer care operations are
disabled unless that BFF explicitly configures a provider factory.

The owning portal composes its care screens over these providers. Explicit
`dispatchDue()` calls create due Communication notices, not a background worker
or proof of delivered push notifications. Preserve separate service discovery,
emergency assistance, Encounter and Communication acceptance gates.

`PortalDemoExchange` receives the existing transactional Confidential Storage
vault. It stores synthetic card discovery records and call events as
Communications, enforces expiry/generation, participant and state-transition
checks, and never contacts GW, Chat or a media provider. Call IDs are bound
across the selected scope; retries cannot overwrite another subject or replay
a terminal transition.

One owning BFF injects memory locally or its configured durable adapter.
`PortalDemoExchangeClient` lets another trusted BFF use that same state through
`createPortalDemoExchangeHandler`, rather than creating a second process-local
store. The handler requires a private service credential, compares it in
constant time, rejects placeholder credentials, bounds requests to 32 KiB and
locks requests to its configured non-production Demo scope. Credentials never
enter browser props. The caller BFF must first verify the account, PIN profile,
sector/role capability and subject scope; a service credential does not prove
professional authority. Normal Test Network use cases retain their GW path.

Demo card lookup accepts the unformatted or displayed 21-digit number and an
exact registered card DID or subject identifier. All forms resolve inside the
same owning BFF directory and retain its scope and expiry checks. An identifier
does not grant access to encounters or other subject data. Sharing a Firebase
project alone does not join independently named collections or vaults.

LiveKit receives separate short-lived participant grants. RTC credentials,
tokens, signaling and media do not belong in Communication history. Optional
Terminology, media and assistant services remain independent use-case gates.

`secure-organization-registration` owns the trusted Node transport used after
an application has been reviewed: deterministic reconstruction of the exact
controller bootstrap wallet, encrypted organization verification or credential
reissuance, and confirmation of the exact accepted Offer through Order. It
does not own portal forms, admission policy, user authentication, application
storage, payment policy or professional operations.
The capability-by-capability source decision is recorded in
[`docs/ORGANIZATION_REGISTRATION_SOURCE_EVALUATION.md`](docs/ORGANIZATION_REGISTRATION_SOURCE_EVALUATION.md).

```text
antifraud-data-utils-ts + fhir-data-utils-ts
    ↓
sos-data-utils-ts
    ↓
sos-sdk-core-ts
    ↓
sos-sdk-node-ts
```

This package owns reusable server-side Node transport, credentials,
persistence, jobs and prompt-audio runtime behavior. It does not own
deterministic data contracts, common authorization or sector policy. Downstream
applications consume it without creating dependencies between one another.

`TransactionalVaultRepository` extends the existing Confidential Storage port
with atomic operations without changing the frozen base interface. All-local
BFFs inject `TransactionalMemoryVaultRepository`; durable composition roots
implement the same capability with their database's native transaction.
Callbacks must use their supplied transaction port and perform reads before
writes. A failed operation commits nothing, and competing claims serialize.
Memory is process-owned, disposable and unsuitable for production persistence.

`createVaultServerPasskeyStore` stores credentials, ceremonies and one-use
access through that port. The host provides logical collection names and the
adapter provides deployment/network/host isolation. No account use case should
select Firestore directly merely because the deployed adapter is Firestore.
WebAuthn verification, ownership checks and secret sealing remain in the
existing server passkey service; this store provides atomic persistence.

`BundleSyncDraftService` is the trusted-runtime adapter for the shared durable
editor outbox. The application injects protected storage, payload protection
and the real provider executor. The service stores no clear clinical Bundle,
reuses the same idempotent draft after transient failures, and does not report
confirmation until the provider write has been followed by authoritative
readback.

It consumes the SOS data package's batch contracts and the Core-owned
Communication editors. Add a SOS Node adapter only when a real shared channel workflow
requires runtime behavior, following the
[clinical accessor adoption matrix](https://github.com/soschain/sos-data-utils-ts/blob/main/docs/CLINICAL_TYPED_ACCESSOR_ADOPTION.md).
Portals and assistants without that editor remain on their verified versions.

The first adapter, `SosEmergencyDispatchClient`, sends an already-authorized
emergency request over HTTPS with a stable idempotency key and validates the
provider acknowledgement. The bearer credential remains only in the trusted
Node runtime.

`sos-sdk-node-ts/bff-email-assertion` lets one authenticated BFF present a
normalized email to one exact receiving BFF for a short-lived, named purpose.
The receiving application still authorizes the operation and should reject
replay where it matters. Never expose the shared secret or let a browser set
the trusted issuer, audience, purpose or identity claims.

`sos-sdk-node-ts/subject-card-directory-client` owns the complete asynchronous
SOS GW Organization/License search and polling protocol used by every portal
BFF. It matches exact aliases inside `Organization.sameAs` CSV values and
rejects removed animal-card DID layouts before UI mapping. See
[the authorized subject directory contract](docs/AUTHORIZED_SUBJECT_DIRECTORY.md).

`sos-sdk-node-ts/portable-professional-evidence` lets a trusted BFF discover
existing professional roles from an exact configured provider using country,
optional ISO 3166-2 region, organization legal identifier, sector and one
BFF-verified contact. Supply `verifiedContact: { contactKind: 'phone', contact }`
for a phone, or the corresponding `email` channel. The previous `verifiedEmail`
input remains supported separately; supplying both identities fails. The BFF,
not this data argument, verifies the identity-provider token and contact binding.
The shared Antifraud identity builder preserves the existing actor hash/DID.
It derives candidate employee DIDs only from the governed role catalog
and returns a role only when the authoritative employee DID document binds the
expected authorization URN. These routing inputs and a later browser role
choice grant no authority by themselves.

These identifiers have distinct jobs:

- The stable actor `urn:multibase:...` hashes a normalized contact with SHA3-256.
- The operational employee `did:web:...:employee:...:<role>` uses that contact
  hash and a separate role.
- The host-independent CDS authorization URN's `member` component encodes the
  employee UUID's 16 raw bytes as base58btc. It is **not** the contact hash.

For an existing fetched employee DID, resolution requires the selected contact's
operational DID and the alias's organization, jurisdiction and role to agree.
Direct UUID authorization-URN resolution remains routing before DCR and performs
no employee-DID fetch. It does not verify a signature, licence existence or the
UUID's ownership by the selected contact. The owning profile manager calls
`Token/_exchange`, where GW resolves the issued licence and verifies its contact,
organization, employee UUID and role before consuming activation and issuing a
DCR token. Requiring an employee DID earlier would block legitimate enrollment
before that operational DID is published.
Technical-sector role catalogues remain unchanged in this resolver batch.
Phone routing support does not close the gateway's remaining email-only
portable licence-resolution guard or the portal's email-only enrollment APIs.
Those authority paths require their own implementation and real-boundary proof.

`sos-sdk-node-ts/host-organization-directory-client` is the separate trusted-
BFF client for a host operator's organization directory. It sends the
canonical `org.schema/Organization/_search` request, polls the matching
response route and returns the privacy-minimized, paginated Bundle projection.
The host jurisdiction and network come from trusted server configuration;
they are never browser-selected authority.

## Recipient devices and browser push

`PortalPushDeliveryService` uses the injected transactional vault and server
profile sealer to bind browser subscriptions to the verified recipient. The
BFF supplies scope and actor; browser input cannot select either authority.
Subscription credentials stay sealed. Per-device notice jobs can commit with
the call Communication and use bounded retries, leases, expiry and revocation.
`dispatchScope` supports a trusted worker while recipient pages are closed;
the host owns worker authentication and scheduling.

`sos-sdk-node-ts/portal-web-push` provides `createPortalWebPushSender` for
encrypted Web Push with server-only VAPID credentials, approved endpoint
origins and connection-time rejection of private addresses. Provider acceptance
is distinct from browser/OS delivery. Native push and email/SMS require their
own adapters and evidence.

## Secure-message CSPRNG adapter

`sos-sdk-node-ts/secure-message-crypto` exports `NodeSecureRandomSource` and
`createNodeSecureMessageCrypto()`. Node supplies only bytes from
`node:crypto.randomBytes`; the runtime-neutral `sos-sdk-core-ts` package owns
ML-KEM, key derivation, recipient CEK wrapping and AES content encryption.

The factory handles UTF-8 text and binary audio through the same byte-oriented
API. Applications select the protected `contentType`, apply their own upload or
audio-duration limits, and authorize every recipient change before calling the
shared core. See [docs/SECURE_MESSAGES.md](docs/SECURE_MESSAGES.md).

## Immutable prompt audio

`sos-sdk-node-ts/prompt-audio-runtime` hashes the canonical descriptor produced
by `sos-data-utils-ts/prompt-audio`, coalesces concurrent misses, persists the
audio and prewarms prompts sequentially. It includes a filesystem adapter for
local execution and an ElevenLabs multilingual-v2 synthesizer. A production
runtime supplies its approved durable-object-store adapter. Complete live OTPs
are never cache entries; ICA composes static prefix and digit assets. See
[docs/PROMPT_AUDIO_RUNTIME.md](docs/PROMPT_AUDIO_RUNTIME.md).

```bash
npm ci
npm run check
```


## Persisted Encounter journeys and Consent

`sos-sdk-node-ts/portal-care-vault` exposes `PortalCareVaultProvider.mutateEncounter` and the
`encounter` peer operation. A trusted BFF resolves the exact subject, service,
provider, actor and allowed state before constructing `PortalEncounterMutation`.
The browser sends intent rather than native resources or authority claims.

One transaction commits the Encounter stages, immutable EncounterHistory,
Communication notices and actor-bound retry receipt. Supply a stable
`operationId` for retries and the current `expectedRevision` for a mutation.
A return to an existing held Encounter also supplies its destination revision.
An optional `relatedTask` carries the exact linked assistance Task and its
revision, so triage and clinical state change together or roll back together.
Task writes require their own authorization. The optional delivery hook runs
once per atomic operation, even when both Task and Encounter notices are saved. Hidden provider records cannot be
replaced by reusing their references. Direct generic history writes are denied.

`PortalCareVaultProvider.requestEmergency` and the `emergency` peer operation
accept `PortalEmergencyRequestInput`: the shared Core emergency input plus an
optional trusted `plannedEncounter`. One vault transaction stores the
ServiceRequest, its triage Task, optional patient Communication and optional
planned Encounter, with a retry receipt bound to the actor and intake
idempotency key. The planned Encounter must match the subject and target
service; an explicit Encounter link must agree with its reference. Existing
Encounter references still resolve to authorized records without being changed.
Literal body text remains separate from Narrative and notes. Later retries with
the same intent retain the first stored timestamps and return that operation's
stored graph. Caller-owned Encounter periods, coding, message and routing remain
bound, and every retry checks current authority before returning records.
ServiceRequest and patient Communication writes use this transaction rather than
generic resource saves. The BFF retains responsibility for current subject,
service, recipient and role authority through the existing access callbacks.

`transitionEmergencyTriage` and the `emergency-triage` peer operation apply the
shared Core Task lifecycle with the current Task revision and host-resolved
responder. A real linked Encounter also requires its current revision when
starting or completing care; its status and immutable history commit with the
Task. Without an Encounter link, triage changes the Task only. Repeated operation
IDs return the committed result without duplicating milestones. Emergency Task
updates use this operation so a generic save cannot skip the lifecycle or remove
the stored profile to bypass its checks.

`sos-sdk-node-ts/portal-consent-vault` exposes `PortalConsentVaultProvider` over the same
injected transactional vault repository, using a separate collection scoped by
workspace, subject and generation. Store flat Consent claims. Native FHIR
objects belong at explicit projection/import boundaries. `replace` requires
controller write authority and the last snapshot revision; `requestDraft`
requires request authority and never activates a rule. The authenticated peer
handler also persists one Communication carrying the draft Consent Bundle in
the same transaction; a failed audit write rolls back the request. Its saved
receipt binds retries to the requesting actor. Identical draft retries
retain the first stored date and identifier.

Use `evaluate` or `evaluateInTransaction` with the verified recipient, role,
purpose and target. The BFF owns both authorization callbacks and current
membership checks. Membership and emergency-contact status alone do not grant
Encounter access. A reset, expiry or revoked grant must fail on the next read.
The peer endpoint returns effective access only, without exposing unrelated
rules or recipients. Host-provided storage adapters and each network stage
require their own execution evidence.

`careInboxSubjects(scope, participant)` uses the same authenticated peer
endpoint. Its injected `careInboxProvider` must verify the protected recipient
profile and published service Group before discovering any subject. The SDK
does not infer clinical permission from inbox membership. Hosts use
`portalCareResourcesCollection(scopeKey)` from `portal-care-vault` when querying
that existing vault collection, then verify current card generations and TTL.

The registered employee notification client supports
`writeOrganizationPublication(draft)` and `readOrganizationPublication({id, version})`.
It obtains the legal organization from the authenticated Gateway scope and
binds writes to the registered PractitionerRole. The encrypted write receipt
must match the submitted publication and revision. Exact reads validate the
same scope and current validity. The Gateway checks the current recipient
audience before returning the private document.

`OrganizationWorkforceVaultProvider` and `OrganizationCatalogVaultProvider`
are server-side providers over an injected `TransactionalVaultRepository`.
The host supplies the fully scoped collection and verifies the protected
principal; the SDK never selects a tenant from browser input. Workforce
supports invitation delivery state, single-use activation with an atomic
profile callback, licence lifecycle and group membership. Catalog saves
merge canonical resources under one organization with a revision check.
Email delivery stays behind an injected provider and is never performed
inside a vault transaction.

`OrganizationWorkforceVaultProvider` defaults to `invitationDeliveryPolicy:
'required'`. A trusted host may explicitly select `'notification-only'` and
inject a stable `ServerProfileSealer`. Delivery is still attempted and a failed
notification remains `delivery: 'failed'`; the authorized controller's `list`
can retrieve `activationCode` only for a current pending invitation. Ciphertext
is bound to its collection, organization, recipient, role, profile and expiry,
and is removed atomically on successful activation. Sealing and unsealing stay
outside datastore transactions, with authority and current-record rechecks.
Keep this constructor policy under host control, never request input.

Pending legacy hash-only rows return `requiresReissue: true` under the opt-in
policy. Listing never recovers or rotates their code: the controller must
explicitly invoke the normal invitation operation again. Required-delivery
providers cannot reveal or activate a failed opt-in invitation. This policy
changes notification availability only; recipient, code, expiry, capacity and
single-use checks remain mandatory.

`OrganizationWorkforceVaultProvider.addLicenseCapacity` persists an allocation
authorized by the controller with a stable operation ID. An exact retry returns the
current inventory without adding capacity twice; changing its quantity conflicts.
`readLicenseInventory` returns the Data-owned summary from the allocation and
current seat records. Pending invitations reserve capacity, and transactions
prevent two competing invitations from spending the same free seat.

Set `requireLicenseCapacity: true` at host construction to require a persisted
allocation before creating new seats. This option stays under host control.
Existing providers retain their historical admission policy until configured
for managed capacity. A host selecting the existing trial offer calls
`ensureTrialLicenseCapacity` to persist that same allowance once. Reading it
again preserves consumed seats and optional additions; a Demo self-invitation
therefore needs no manual purchase step.

Hosts may also select `requireInstallation: true` with an explicit positive
`maxDevicesPerLicense`. Invitations store that limit without inventing devices.
One-use activation requires `{clientInstanceId,name}` and supplies a newly
persisted registration ID to the profile callback. Registration and profile
creation commit together; a failed callback consumes neither. These browser
registrations are not GW DCR receipts or physical-device attestations.
`requireActiveInstallation` rechecks the exact stored browser/role binding.
A registered controller can load the organization status through
`organizationLifecycle({ action: 'status' })`. Use
`searchEmployees({ email, occupation })` for the employee directory,
`getLicenseDirectory()` for seats and device bindings, and
`searchOrganizationGroups({ operationId, claims })` for tenant groups on
gateways that advertise the Group contract. An empty employee filter
lists the registered tenant's employees. Each method completes its own
signed asynchronous request and matching poll.

Controller-authorized `revokeDevice` targets its actual registration ID;
disabling an employee revokes that role's registrations without changing other
roles. Reactivation restores only the suspended role binding and requires a
fresh PIN-opened session generation; an explicitly revoked browser stays
revoked. Hosts must use these current checks at their protected request boundary,
rather than trusting an earlier session unlock.

Vault capacity is an operational allocation; Network
payments and admission remain with the configured host/GW provider.

Demo BFFs can use these providers with memory or the configured durable vault.
The network composition retains its authorized SDK/GW provider for the same
commands. This adds no separate Demo database or professional authority.
`PortalDemoExchangeClient.catalog` uses the existing peer credential and fixed
scope; its owner-supplied catalog provider must validate controller writes and
organization-bound reads before invoking the vault provider. Permission
request audit labels can likewise come from the owner-validated profile;
labels do not grant or broaden Consent.

Hosts re-read active licence and group assignments before invoking care
providers. Scheduling write capability is separate from encounter write
capability; receiving an appointment assignment never grants clinical
authorship. The SDK preserves those host-supplied capabilities over the
authenticated peer boundary.
### Public registry discovery

`madrid-public-registry` provides the bounded public Madrid dental-source
reader. `public-registry-http` composes account authorization with that reader
for both portal audiences and all access modes. Source records are real
discovery evidence; a listing is neither membership nor a published service.
The reader keeps exact identifier indexes private, caches the source rather
than user queries and never interprets unlabelled projected coordinates as
latitude/longitude. Composition roots may inject reviewed geographic points;
the optional reviewed configuration parser requires an explicit WGS84 CRS and
evidence reference. No paid geocoder is called.

## Prepare a professional wallet offer

Call `prepareProfessionalWalletOffer` on the server after authenticating
the portal account and opening its registered professional profile. Resolve the
gateway URL, tenant route, actor DID, registered client and active role from
that server-side profile. Use its registered presentation signing operation
and the configured tenant wallet issuer URL.

```ts
import { prepareProfessionalWalletOffer } from 'sos-sdk-node-ts'

const offer = await prepareProfessionalWalletOffer({
  gatewayBaseUrl,
  route: registeredProfile.routeContext,
  profile: {
    clientId: registeredProfile.clientId,
    actorDid: registeredProfile.actorDid,
    role: registeredProfessionalRole,
  },
  signPresentation: registeredCustody.signActorPresentationJws,
  credentialIssuer: configuredTenantWalletIssuerUrl,
  credentialConfigurationId: configuredProfessionalCredentialId,
})
```

For a reviewed employer identity or qualification offer, use the exact
`credentialConfigurationId` enabled by the trusted tenant issuer. Omit it for
the tenant's default occupation offer. The SDK sends this selection with the
registered profile proof. The issuer independently checks evidence and holder
eligibility and supplies the credential claims.

Return `offerUri` and `transactionCode` only to the same authenticated
account. Display the code separately from the offer link or QR. Keep the
profile proof, private key, and issuer backend authentication in their
respective custody boundaries.

For authorization code, call `prepareProfessionalWalletAuthorizationCodeOffer`
with the same registered profile inputs plus the exact reviewed
`credentialConfigurationId` and configured `authorizationServerIssuer`.
The SDK requests the authorization-code grant and validates the returned
tenant, credential configuration, external server and opaque issuer state.
Return only the resulting `launchUri` to the account that requested it.

## Present a reviewed professional credential

Use `startProfessionalWalletPresentation` with the same authenticated
registered-profile options, the reviewed `credentialConfigurationId` and
the server-configured HTTPS `verifierRequestOrigin`. Return its `launchUri`
and opaque `reference` to the authenticated account. For a later status
check, reauthorize that profile and call
`checkProfessionalWalletPresentation` with the same profile and configuration
plus the `reference`. Each call signs a fresh proof for the tenant's
`_present` endpoint. The response contains only `outcome`, and the Gateway
consumes a terminal result. The launch link uses the OpenID4VP HAIP scheme.
[OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#name-openid-for-verifiable-prese)


## Payer documentation packages

Use `createPayerDtrQuestionnairePackageClient` in a trusted clinical server
when the current CRD assertion calls for documentation. Supply the same
authorized R4 ServiceRequest, primary Coverage and opaque assertion ID, and
check that the same clinical grant is current before dispatch and before
returning results. The adapter posts FHIR Parameters to the enrolled payer's
`Questionnaire/$questionnaire-package` operation over HTTPS.

This initial retrieval profile supports one order and one coverage. It checks
each returned collection for a version-bound Questionnaire and an initial
QuestionnaireResponse that matches the selected patient, ServiceRequest and
Coverage. References can be relative or absolute to the enrolled EHR.
Packages can include Libraries, ValueSets and prepopulated answers. Keep them
on the trusted server. The shared payer transport bounds responses to 64 KiB
and refuses redirects. An outage, a mismatched response, an error outcome or a
withdrawn grant yields an unavailable result. The adapter preserves clinical
care independence and supplies no claim adjudication or payment decision.

Registered clinical hosts can use `retrieveEmergencyDocumentationPackages`
on the clinical care client to chain CRD and DTR for the current assignee of
an active human emergency Task. The command accepts only the Task reference.
The trusted resolver supplies both enrolled payer clients and current clinical
authority. The SDK takes the context from the matching CRD response and
dispatches DTR only when CRD explicitly requests clinical documentation.
The `not-requested` result means that this initial clinical profile did not
dispatch a DTR request. Task assignment and disclosure are checked again
before the server receives a package.

The local HTTP fixture covers exact POST content, mismatched patient,
order and coverage, malformed packages, redirects, outages and revocation. A clinical renderer,
dependency execution, work-in-progress resume, completed response submission
and live payer enrollment have separate acceptance requirements.

[HL7 Da Vinci DTR 2.2.0 questionnaire package operation](https://hl7.org/fhir/us/davinci-dtr/2.2.0/en/OperationDefinition-questionnaire-package.html)

## Payer coverage requirements discovery

`createPayerCoverageRequirementsClient` sends one R4 draft ServiceRequest and
its authorized primary Coverage to a configured Da Vinci CRD 2.2.1 order-sign
CDS Hooks service. Configure the exact payer endpoint and prefetch key declared
for direct Coverage retrieval. Supply the current EHR order, patient, Encounter,
clinician context and authorized payer token through trusted server-side
configuration. The client sends no EHR access token in the hook body.

A usable response updates the selected ServiceRequest only with a coverage
information extension. The client returns the payer's coverage code, prior
authorization and documentation codes when supplied, assertion date and trace
identifier. It rechecks current authority before disclosing the result. The
payer's cards and order changes remain outside this response. Keep clinical
care, documentation requests, authorization, claim adjudication and final
payment within their own workflows. The SDK acceptance test uses a local
payer fixture. CH portal integration and payer enrollment have separate gates.

- [CRD supported hooks](https://hl7.org/fhir/us/davinci-crd/2.2.1/en/hooks.html)
- [Coverage Information response profile](https://hl7.org/fhir/us/davinci-crd/2.2.1/en/StructureDefinition-CRDHooksResponse-coverageInformation.html)


### Submit an approved billing claim

Use `createPayerClaimSubmissionClient` with an enrolled billing payer that
supports FHIR R4 conditional `Claim` creation and returns the full Claim for
both create and exact retry. The trusted billing authority selects the completed
encounter, approved Claim, immutable billing identifier, patient, provider,
coverage and payer credential. Every billed item in this profile references
the same approved encounter. Keep the credential and approval check server-side.

The SDK sends `POST Claim` with an `If-None-Exist` identifier condition. Keep
the exact approved payload and identifier across retries after a lost response.
The SDK checks current authority and compares the payer's representation with
the submitted Claim, allowing the payer to assign the resource identifier and
version metadata. Persist the returned payer Claim reference in the billing
system. The receipt means the payer accepted the Claim into its FHIR store.
Adjudication requires a separate `ClaimResponse` from that payer. Use a
separately enrolled adapter for payers that require another billing transport.
[FHIR R4 conditional create](https://hl7.org/fhir/R4/http.html#ccreate) · [FHIR R4 Claim](https://hl7.org/fhir/R4/claim.html)

### Payer adjudication readback

Use `createPayerClaimAdjudicationClient` after the authenticated billing
workflow has associated a payer response identifier with its submitted
claim. The configured FHIR base belongs to the enrolled payer. The
server supplies the approved response and optional version identifiers,
patient, claim, scoped credential and a current-authorization check.
Provide a trusted financial projection from the payer's coding profile.
Only a correlated active, completed ClaimResponse for a claim reaches
that projection. Lost authority or an unavailable result leaves the
adjudication unknown. Eligibility, prior authorization, claim
submission and payment settlement have their own operations.

For settlement, configure the payer's FHIR organization reference as
`insurerReference` and its enrolled commercial organization reference as
`payerOrganizationReference`. Supply the `invoiceBinding` selected from
the billing authority's records alongside the versioned ClaimResponse
selection. The SDK checks the tenant, recipient, clinic, invoice reference,
signed manifest version and PDF identifier against that binding before
contacting the payer. Another invoice with the same total requires its
own approved binding. A prior authorization response provides no final
settlement allocation.
[HL7 FHIR R4 ClaimResponse definitions](https://hl7.org/fhir/R4/claimresponse-definitions.html)

For an enrolled eligibility endpoint, `createPayerCoverageEligibilityClient`
can also call an optional `projectBenefits` profile after correlating the
response. A failed balance projection preserves the answered eligibility
with unavailable benefits. The emergency operation continues to recheck its
authorization before returning either result.

Veterinary emergency eligibility uses the current animal-care assignee and
an enrolled payer reference for the exact animal. The product resolver
provides a separate current authorization check for the responsible person
and the chosen coverage, service and recipient. The SDK checks it before
transmitting the request and again before returning a result. Payer
availability remains independent of starting triage.

The local payer exercise used an HTTP fixture and the shared FHIR
projections before calling the protected Antifraud settlement manager.
An unavailable payer produced no benefit or adjudication result.
The fixture separately reported a deductible balance, an out-of-pocket
balance and a coinsurance term, then returned final patient and insurer
amounts in a completed response. The settlement test reconciled both
direct payment and later insurer reimbursement against those final
amounts. The exercise used synthetic payments and local Firestore.

The human emergency billing trial served final ClaimResponse versions
over HTTP and used the exact FHIR minor-unit projection in the Antifraud
Gateway's settlement authority. It reconciled direct payments, a
reimbursement, an all-patient allocation and an all-insurer allocation
against signed synthetic clinic invoices. The payer outage and a prior
authorization response withheld the settlement. During the outage the
verified original remained readable. The trial used an emulated Firestore
index and synthetic payer and payment-provider evidence.
