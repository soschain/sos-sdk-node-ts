# Registered workforce administration

The existing `WorkforceClient` requires registered encrypted controller transport
for administration. The BFF separately verifies the current owner, controller
profile, wallet session, configured tenant issuer and each selected target. The
GW remains authoritative for controller, licence, role and lifecycle admission.
Pre-DCR key possession enables none of these operations.

`submitWorkflowAccess({resourceType, entries, operationId})` accepts only the
existing Data-owned `OrganizationWorkflowFlatEntry` shape for Group or Consent.
It submits fixed tenant FHIR routes and POST/PATCH relative resource selectors;
it cannot address arbitrary managers or providers. The host still resolves the
controller, employee Occupation and governed capabilities before building a plan,
and saves local authorization only after terminal signed acknowledgements.

Actual Group and Consent replies use the tenant provider issuer and original
caller/thread. The organization route returns versioned `Group-v5.0.0` and
`Consent-v5.0.0` entries with the requested resource type, ID and normalized
claims. The client rejects the unrelated generic Consent acknowledgement and
substituted requested claims. Group accepts POST/PATCH; the routed Consent
owner preserves POST and stored-original inactive PATCH, with full-resource
inactive PUT for explicit original-resource submissions. The gateway retains
current controller, membership and capability admission; Group membership alone
does not confer Consent authority.

`getAdministration` submits fixed Employee and Licence searches, then validates
the response claims into the Data-owned contact union and seven numeric licence
totals. Phone rows contain `telephone`, without an invented email. Both existing
occupation claim keys are recognized deliberately; conflicting roles, foreign
seat/contact links and ambiguous contained Occupations fail closed. The optional
`occupationResourceId` is the actual correlated document ID, not an inferred
FHIR PractitionerRole. Both primary rows and the existing nested search envelope
are supported. The returned evidence remains server-side protocol evidence.

For a professional licence bought through sandbox Checkout,
`dispatchSandboxLicenseInvoice` reads the host's original PDF, UBL and
appended payment receipt. Before requesting any signing or sending originals,
it verifies that the receipt belongs to the issued invoice and matches the
verified timestamp, currency and total in minor units. A paid invoice and a
zero-EUR invoice have different receipt statuses. Only the expected receipt
fields enter the document index. The original receipt bytes are preserved.
The approved delivery service must still match the issuer and recipient,
and delivery succeeds after registering the organization's proof.
When a portal has already confirmed the Order with its authenticated workforce
client, use `dispatchConfirmedSandboxLicenseInvoice` with that server-side
result, the expected Offer, the current tenant and the enrolled host issuer.
This uses the same invoice and payment evidence checks without resubmitting
the checkout in the delivery call.

`changeEmployee` preserves current DELETE/POST batch and explicit purge paths.
`revokeDevice` targets one exact licence and client. Neither expands a wildcard
or silently releases another seat. Terminal acknowledgements must identify the
requested employee or revoked device.

`requestEmployeeLicenseOffer` requests a priced, quantity-bound quotation. It
never confirms payment. `confirmLicenseOrder` is a separate host-registry call
with an exact accepted Offer and caller-supplied verified payment evidence. It
does not invent a zero price, bypass paid-provider proof or invoke `_add`.

For a Professional licence paid through Stripe Sandbox,
`confirmSandboxLicenseOrder` uses that same registered host route and returns
the issued FHIR collection and its issuer, recipient and invoice binding.
Use the server-side collection with the authorized original reader and
Antifraud delivery service. The browser receives the checkout confirmation.
A failed host response or a collection for a different offer, tenant,
issuer or invoice cannot enter the delivery flow. Retry the same approved
Offer and Checkout Session when delivery has to resume.

`dispatchSandboxLicenseInvoice` composes the registered confirmation, the
FHIR `readIssuedInvoiceCollection` reader and the approved signed invoice
sender. Give the resolver the current seller and buyer enrollment. Its send
operation uses the Antifraud sender with that enrollment and current scoped
credentials. Keep the exact PDF, UBL and separate receipt content identifiers
across retries and wait for proof registration before reporting delivery.

A composed local run used a synthetic confirmed collection, the canonical
FHIR reader and the addressed Antifraud Gateway with Firestore emulation.
The buyer recovered all three original files. Retrying returned the same
delivery receipts, and both invoice representations resolved to the
registered organization proof. This run covers delivery after confirmation.
The live payment provider and application wiring have separate gates.

Host registry routing is explicit constructor configuration:
`hostRegistry: {hostDid, jurisdiction, hostNetwork, responseIssuer,
secureTransportAdapter}`. Its independently configured gateway keys and response
issuer stay separate from the durable tenant provider. A tenant-routed Offer is
host-issued; Employee replies use the tenant issuer, Licence replies the tenant
provider, and host Order/lifecycle replies the configured host issuer.

`organizationLifecycle` returns authoritative status snapshots after status,
disable or enable. Successful purge instead returns a validated purge receipt;
it neither queries a deleted registry nor fabricates zero descendant counters.
Operation references identify acknowledgements and are not blockchain proof.

Read-only historical wire references:

- [resource operations](https://github.com/Global-DataCare/gdc-sdk-node-ts/blob/main/src/resource-operations.ts)
- [route construction](https://github.com/Global-DataCare/gdc-sdk-node-ts/blob/main/src/runtime-client-paths.ts)
- [explicit licence Order](https://github.com/Global-DataCare/gdc-sdk-node-ts/blob/main/src/organization-license-order.ts)

No production import or dependency on those sources is introduced. Synthetic
real-crypto peer tests establish protocol binding, not deployed GW authorization,
cloud persistence, Fabric acceptance or a completed portal journey.
