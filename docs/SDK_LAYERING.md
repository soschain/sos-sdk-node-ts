# Shared Node SDK boundary

```mermaid
flowchart TB
  AF["antifraud-data-utils-ts"] --> DATA["sos-data-utils-ts<br/>deterministic contracts"]
  FHIR["fhir-data-utils-ts"] --> DATA
  DATA --> CORE["sos-sdk-core-ts<br/>runtime-neutral authorization"]
  DATA --> NODE["sos-sdk-node-ts<br/>product-neutral Node adapters"]
  CORE --> NODE
  NODE --> RUNTIME["SOSCHAIN trusted Node runtimes"]
```

`sos-sdk-node-ts` is the common Node-runtime layer; it is not the SOSChain
product SDK. Product-neutral storage, transport, credential, job and audio
adapters belong here. Sector policy remains in downstream applications, and no
shared package may depend back on a product SDK.

## Release acceptance scope

Follow the canonical [SOS Data layering and release contract](https://github.com/soschain/sos-data-utils-ts/blob/main/docs/SDK_LAYERING.md).
Jurisdiction-specific integration journeys are optional and nonblocking unless
the change affects that exact flow. Unaffected Demo and general technology-
sector lifecycles do not wait for Spain's certificate-signed PDF or another
jurisdiction's fixture. The selected lifecycle's own authority and custody
requirements remain mandatory.

When a jurisdiction flow changes, its affected regression is mandatory; a
selected failure never becomes a skip, synthetic success or green release
claim. Record the selected scope and distinguish user journeys from their
execution variants. This rule changes no runtime, authentication or policy.

For immutable prompt audio, `sos-data-utils-ts/prompt-audio` produces the
canonical descriptor and localized numeric-code fragments. This package
hashes that exact descriptor, stores the resulting bytes durably and invokes
the configured provider only on a miss. Complete activation or verification
codes remain ICA state and are played by composing reusable digit assets.

## Booking across sectors

A booking workflow has a provider, service, Place, calendar, slot and
reservation. Its common rules cover capacity, temporary holds, revision
checks, acceptance, changes, cancellation and notification delivery. Staff
permissions distinguish viewing from managing an organization's bookings.
Keep the booking and slot update in the same authoritative transaction so
concurrent requests cannot both claim the same capacity.

Health integrations keep their existing claims-first FHIR profile
([`Schedule`](https://hl7.org/fhir/R5/schedule.html),
[`Slot`](https://hl7.org/fhir/R5/slot.html),
[`Appointment`](https://hl7.org/fhir/R5/appointment.html) and
[`AppointmentResponse`](https://hl7.org/fhir/R5/appointmentresponse.html)).
The registered appointment client is the health adapter. The
[Antifraud booking policies](https://github.com/antifraudservices/antifraud-data-utils-ts/blob/8261d0231c4c7f2dd773078667a42f7a69ef9668/src/booking-transitions.ts)
define which provider and recipient actions can change a booking's state,
and whether each action commits, releases or keeps capacity. The healthcare
adapter maps those states to FHIR claims. Each booking has one authoritative
record and follows its provider's current access policy.

Outside health, Schema.org [`Reservation`](https://schema.org/Reservation)
can represent a reservation and [`ReserveAction`](https://schema.org/ReserveAction)
can describe the booking action when they fit the sector. Schema.org
[`Schedule`](https://schema.org/Schedule) describes recurring events.
Capacity, holds, revision checks and staff access remain application rules.
The sector-neutral calendar and reservation record contracts, non-health
runtime adapter and non-health booking acceptance test are pending.

## Payer eligibility

The host authorizes the clinical actor for the encounter, resolves the
enrolled payer and selects the payer endpoint and audience-specific access
token. The Node SDK passes the shared one-coverage, one-service FHIR R4
`CoverageEligibilityRequest` to the configured synchronous endpoint. It
correlates a complete response to the original request, patient, payer,
coverage, service and purpose before returning flat claims.

The registered-employee client reads the signed Gateway triage task and
requires the human-care actor assigned to an accepted or in-progress task.
The BFF resolves the coverage, payer mapping and disclosure authority for
the exact subject and service request. Clinical custody alone does not grant
disclosure to an insurer. The client rechecks both the task and independent
coverage authority around the payer request. This inquiry changes no
clinical state.

The application can continue care when the payer answer is unavailable.
Preserve the difference between a confirmed inactive policy and an unknown
answer. The owning BFF can select the FHIR Data Utils
`readCoverageEligibilityBalances` reader as its `projectBenefits` callback
and supply the enrolled payer's network, individual or family unit, term,
currency and benefit codes. The emergency query retains the callback's
return type. A positive, correlated eligibility answer can carry balances
whose allowed, used or remaining amounts are unknown. The view should
preserve those missing values. When validation rejects the benefit
projection, the client still returns the correlated coverage answer.

Claim adjudication and payment reconciliation are subsequent operations.
Use Da Vinci CRD to discover coverage requirements, DTR for documentation
rules and templates, and PAS for applicable prior authorization. PCT
addresses estimates and price transparency. PDex addresses payer data
exchange. Each integration has its own profile and endpoint requirements.

Use `createPayerPriorAuthorizationInquiryClient` for a manual PAS 2.2.1
inquiry when a clinician or billing worker needs to retrieve the review
of an existing authorization. The trusted host supplies the validated
FHIR R4 inquiry Bundle, the authorized original claim and service item,
and an audience-specific credential for the enrolled payer. The SDK posts
the Bundle to `Claim/$inquire` and selects one response from the returned
Parameters. The returned review action is scoped to the patient, payer,
focal coverage, claim and service item. The host resolves a replaced claim
through its authoritative mapping before selecting that later claim.
An unlinked response or an ambiguous match stays unavailable.
[HL7 Da Vinci PAS inquiry operation](https://hl7.org/fhir/us/davinci-pas/en/OperationDefinition-Claim-inquiry.html)

The operation returns the payer's item review code and optional review
reference. A completed exchange can carry a pending item review.
`RegisteredEmployeeClinicalCareClient.queryEmergencyPriorAuthorization`
accepts only the Task reference from the clinical command. The signed
human Task must be accepted or in progress and assigned to the current
professional. The trusted resolver binds the existing authorization to
the same subject and service request and checks an independent disclosure
grant. Reassignment, a changed Task version or withdrawal of that grant
withholds the payer's result. The registered-client test uses a signed
Gateway fixture and a synthetic PAS endpoint over HTTP. It starts care
with the payer unavailable.

Use `createPayerPriorAuthorizationSubmissionClient` for an approved
single-service PAS request that includes a completed DTR questionnaire
response. The EHR owns form completion and supplies its reviewed R4
Bundle. The SDK checks the exact response revision, payer, patient,
Coverage, Encounter and order, the payer's DTR prior authorization
purpose, and the Claim item's reference to the supporting documentation.
The authorization callback checks the exact Bundle digest. The host
atomically reserves the transaction in its scoped Vault before sending.
The SDK sends the original approved Bundle to the enrolled payer and
returns only the correlated item review. When an answer is lost, the
existing reservation prevents automatic resubmission. Reconcile the
outcome using the payer's inquiry and follow-up workflow.
[HL7 DTR downstream use](https://hl7.org/fhir/us/davinci-dtr/en/specification.html#passing-dtr-questionnaireresponses-to-downstream-processes)
[HL7 PAS submission](https://hl7.org/fhir/us/davinci-pas/en/OperationDefinition-Claim-submit.html)

`RegisteredEmployeeClinicalCareClient.submitEmergencyPriorAuthorization`
accepts the Task reference and resolves the EHR submission through the
current human assignee's authority. It rechecks the Task and disclosure
before the reservation, before sending and after the payer answers.
The local integration exercised a signed Gateway fixture, a synthetic
payer on loopback, and a transactional memory Vault. Care started
during an outage, then the exact completed DTR response was sent once.
The payer returned a pending review. The Task readback remained in
progress, and the same submission could not trigger a second payer call.

Starting emergency care, submitting authorization requests, tracking subscription
notifications and reconciling final invoice amounts remain independent
operations. Local HTTP tests exercise completed and pending reviews,
outage, access withdrawal and rejection of a final billing response on
the inquiry route. Hosted payer profiles and clinical portal integration
require their own acceptance evidence.
[HL7 Da Vinci PAS technical specification](https://hl7.org/fhir/us/davinci-pas/en/specification.html)

The billing authority combines the enrolled payer's versioned
`ClaimResponse` read with `readPayerInvoiceSettlement`. It selects the
signed invoice, maps the commercial insurer to the FHIR payer and confirms
current access to the invoice and decision. Configure the payer client's
`payerOrganizationReference` from that mapping. Resolve the decision's
`invoiceBinding` from the billing authority for the exact tenant,
recipient, clinic, invoice reference, signed manifest and PDF. The FHIR responsibility
projection supplies exact minor-unit amounts. The SDK returns the
commercial references and amounts only when both reported amounts
reconcile against the invoice total in the selected currency. The payment
provider supplies separate evidence of settled transfers.

For clinic invoice delivery, the host selects the authenticated EHR
collection, subject, billing recipient and enrolled destination index.
`dispatchIssuedClinicInvoice` retrieves the bound PDF and UBL through the
FHIR reader. The host resolves the current recipient routing, maps the
FHIR issuer to the enrolled clinic and delegates filing and proof
registration to the shared Antifraud signed invoice delivery service.
The registered invoice version must be available before the portal
offers the verified original or its derived FHIR export.

When the clinic's commercial issuer reference differs from its clinical
Organization reference, the portal's trusted `resolveDocument` authority
returns `projection.fhirIssuerReference` from its reviewed mapping. The
export checks the clinical Invoice issuer against that reference. PDF access
continues to bind to the commercial issuer and signed version. The request
pins the complete selection, including the mapping, until readback finishes.

Both configured portal authorities require registered encrypted verification
through `resolveInvoiceCommunication(cookie, selection)`. The authority
resolves transport for the current session and the exact authorized PDF
selection. The SOS SDK rechecks that selection before passing the transport
to the shared Antifraud PDF BFF. The installed Antifraud Node SDK must
provide `prepareIndexedInvoiceVerification` for the holder and
`prepareDisclosedInvoiceVerification` for staff with a disclosure grant.
The BFF cannot open the configured reader without the applicable capability.
The browser downloads from its BFF, and the BFF retrieves the original
using the encrypted Gateway POST exchange. The same original must be
read and verified before exporting an unsigned FHIR R4 or R5 collection.

[HL7 FHIR R4 CoverageEligibilityRequest](https://hl7.org/fhir/R4/coverageeligibilityrequest.html)
[HL7 FHIR R4 CoverageEligibilityResponse](https://hl7.org/fhir/R4/coverageeligibilityresponse.html)
[HL7 Benefit Type Codes](https://terminology.hl7.org/7.4.0/en/CodeSystem-benefit-type.html)
[HL7 Da Vinci Coverage Requirements Discovery](https://hl7.org/fhir/us/davinci-crd/)
[HL7 Da Vinci Documentation Templates and Rules](https://hl7.org/fhir/us/davinci-dtr/)
[HL7 Da Vinci Prior Authorization Support](https://hl7.org/fhir/us/davinci-pas/)
[HL7 Da Vinci Patient Cost Transparency](https://hl7.org/fhir/us/davinci-pct/)
[HL7 Da Vinci Payer Data Exchange](https://hl7.org/fhir/us/davinci-pdex/)
