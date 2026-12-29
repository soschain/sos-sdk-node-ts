import {createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {
  openVerifiedDidCommCommunicationBatch, type CommunicationBatchCryptography, type RegisteredCommunicationBatchPolicy,
} from 'antifraud-data-utils-ts/didcomm-contracts'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import type {FhirBundle, FhirResource} from 'fhir-data-utils-ts'

type Enrollment = Omit<RegisteredCommunicationBatchPolicy, 'now'>
type DeliveryScope = Readonly<{
  sender: string
  recipient: string
  clientId: string
  messageId: string
  threadId: string
  communicationId: string
  attachmentId: string
}>
type Original = Readonly<{
  reference: string
  version: string
  issuerReference: string
  contentId: string
}>
type CalendarProjection = Readonly<{
  communication: FhirResource
  appointment: FhirResource
  documentId: string
}>
type DeliverySelection = CalendarProjection & Readonly<{
  grantRevision: string
  original: Original
}>
type AuthorizedCalendarDeliveryConfiguration = Readonly<{
  cryptography: CommunicationBatchCryptography
  now?: () => number
  release: 'r4' | 'r5'
  fhirBaseUrl: string
  resolveEnrollment(): Promise<Enrollment | undefined>
  /** Resolve the current grant and verified original for this exact registered delivery. */
  resolveDelivery(scope: DeliveryScope): Promise<DeliverySelection | undefined>
  buildCalendarBatch(
    items: readonly (CalendarProjection & Readonly<{bytes: Uint8Array}>)[],
    release: 'r4' | 'r5',
    fhirBaseUrl: string,
  ): FhirBundle
}>

function availableReference(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !/\s/u.test(value)
}

/** Project a registered inline calendar delivery. Filing a document requires a separate action. */
export async function projectAuthorizedCalendarDelivery(
  encrypted: string,
  config: AuthorizedCalendarDeliveryConfiguration,
): Promise<Readonly<{
  bundle: FhirBundle
  originals: readonly (Original & Readonly<{communicationId: string}>)[]
}>> {
  const unavailable = () => new Error('calendar_delivery_unavailable')
  const now = config.now ?? (() => Math.floor(Date.now() / 1000))
  try {
    const enrollment = structuredClone(await config.resolveEnrollment())
    if (!enrollment) throw unavailable()
    const batch = await openVerifiedDidCommCommunicationBatch(encrypted, {...enrollment, now: now()}, config.cryptography)
    const selections = await Promise.all(batch.entries.map(async ({communication, attachments, operations}) => {
      const attachment = attachments[0]
      if (operations.length || attachments.length !== 1 || attachment.media_type !== 'text/calendar' ||
          !('base64' in attachment.data)) throw unavailable()

      const bytes = Buffer.from(attachment.data.base64, 'base64url')
      if (!bytes.length || bytes.length !== attachment.byte_count || bytes.toString('base64url') !== attachment.data.base64) {
        throw unavailable()
      }
      const scope: DeliveryScope = Object.freeze({
        sender: enrollment.sender, recipient: enrollment.recipient, clientId: enrollment.clientId,
        messageId: batch.messageId, threadId: batch.threadId, communicationId: communication.id, attachmentId: attachment.id,
      })
      const selected = structuredClone(await config.resolveDelivery(scope))
      if (!selected || selected.communication.id !== scope.communicationId || !availableReference(selected.grantRevision)) {
        throw unavailable()
      }
      const {reference, version, issuerReference, contentId} = selected.original
      if (![reference, version, issuerReference].every(availableReference) ||
          buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()) !== contentId) {
        throw unavailable()
      }
      return {scope, selected, bytes}
    }))
    const bundle = config.buildCalendarBatch(selections.map(({selected, bytes}) => ({
      communication: structuredClone(selected.communication),
      appointment: structuredClone(selected.appointment),
      documentId: selected.documentId,
      bytes,
    })), config.release, config.fhirBaseUrl)

    // The projection may take time. Never let a previously valid grant extend access.
    const current = await Promise.all(selections.map(({scope}) => config.resolveDelivery(scope)))
    if (!selections.every(({selected}, index) => isDeepStrictEqual(selected, current[index])) ||
        !isDeepStrictEqual(enrollment, await config.resolveEnrollment()) || batch.expiresAt <= now()) {
      throw unavailable()
    }
    const originals = selections.map(({scope, selected}) => {
      const {reference, version, issuerReference, contentId} = selected.original
      return {communicationId: scope.communicationId, reference, version, issuerReference, contentId}
    })
    return {bundle, originals}
  } catch {
    throw unavailable()
  }
}
