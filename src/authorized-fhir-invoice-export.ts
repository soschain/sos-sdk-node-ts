import {createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {
  assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest,
} from 'antifraud-data-utils-ts/identity-assurance'
import {FhirVersions, type FhirBundle} from 'fhir-data-utils-ts'
import {DocumentReferenceClaim, InvoiceClaim} from 'fhir-data-utils-ts/claims'

type IndexedClaims = Readonly<{id: string; claims: Readonly<Record<string, string>>}>
export type AuthorizedInvoiceProjection = Readonly<{
  invoiceReference: string
  manifestVersion: string
  pdfArtifactId: string
  invoice: IndexedClaims
  documentId: string
  provenanceId: string
  recorded: string
}>
type ProjectionInput = Readonly<{
  invoice: IndexedClaims
  document: IndexedClaims
  provenanceId: string
  fhirBaseUrl: string
  projection: Readonly<{recorded: string; agent: string}>
}>
type ProjectionVersion = typeof FhirVersions.R401 | typeof FhirVersions.R5
type Configuration = Readonly<{
  portalOrigin: string
  pdfPath: string
  exporterReference: string
  resolveInvoice(cookie: string, invoiceReference: string, manifestVersion: string): Promise<AuthorizedInvoiceProjection | undefined>
  readVerifiedPdf(request: Request): Promise<Response>
  buildCollection(input: ProjectionInput, version: ProjectionVersion): FhirBundle
}>

const privateHeaders = {'cache-control': 'private, no-store', 'x-content-type-options': 'nosniff'}
const maxPdfBytes = 2 * 1024 * 1024
const invoiceReferenceShape = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const reject = (status: number) => Response.json({error: 'Invoice export is unavailable.'}, {status, headers: privateHeaders})

/** Serve a derived collection only when the current session can recover its exact signed source. */
export function createAuthorizedFhirInvoiceExport(config: Configuration) {
  const portal = new URL(config.portalOrigin)
  const pdfUrl = new URL(config.pdfPath, portal)
  const exporter = config.exporterReference
  if (portal.protocol !== 'https:' || portal.username || portal.password || portal.pathname !== '/' ||
    portal.search || portal.hash || pdfUrl.origin !== portal.origin || pdfUrl.pathname !== config.pdfPath ||
    pdfUrl.pathname === '/' || !/^\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+$/u.test(config.pdfPath) ||
    !exporter || exporter !== exporter.trim()) throw new TypeError('Invalid invoice export configuration.')

  return async (request: Request): Promise<Response> => {
    if (request.method !== 'GET') return reject(405)
    const target = new URL(request.url)
    if (target.origin !== portal.origin || request.headers.get('sec-fetch-site') !== 'same-origin') return reject(403)
    const cookie = request.headers.get('cookie')
    if (!cookie) return reject(401)
    const reference = target.searchParams.get('invoice')
    const manifestVersion = target.searchParams.get('version')
    const release = target.searchParams.get('fhirVersion')
    if (target.searchParams.size !== 3 || !reference || !invoiceReferenceShape.test(reference) ||
      !manifestVersion || (release !== FhirVersions.R4 && release !== FhirVersions.R5)) return reject(400)
    try {
      assertSha3_384EvidenceContentId(manifestVersion)
    } catch {
      return reject(400)
    }

    try {
      const resolve = () => config.resolveInvoice(cookie, reference, manifestVersion)
      const invoice = structuredClone(await resolve())
      if (!invoice || invoice.invoiceReference !== reference || invoice.manifestVersion !== manifestVersion) return reject(404)
      assertSha3_384EvidenceContentId(invoice.pdfArtifactId)
      if (invoice.invoice.claims[InvoiceClaim.Issuer] === exporter) return reject(502)
      const attachment = new URL(pdfUrl)
      attachment.search = new URLSearchParams({invoice: reference, version: manifestVersion}).toString()
      const pdf = await config.readVerifiedPdf(new Request(attachment, {
        headers: {cookie, 'sec-fetch-site': 'same-origin'}, signal: request.signal,
      }))
      if (await readPdfContentId(pdf) !== invoice.pdfArtifactId || !isDeepStrictEqual(await resolve(), invoice)) {
        return reject(404)
      }
      const bundle = config.buildCollection({
        invoice: invoice.invoice,
        provenanceId: invoice.provenanceId,
        fhirBaseUrl: portal.origin + '/fhir/' + release,
        document: {id: invoice.documentId, claims: {
          [DocumentReferenceClaim.Identifier]: portal.origin + '/invoice-pdf-content|' + invoice.pdfArtifactId,
          [DocumentReferenceClaim.ContentType]: 'application/pdf',
          [DocumentReferenceClaim.Location]: attachment.href,
        }},
        projection: {recorded: invoice.recorded, agent: exporter},
      }, release === FhirVersions.R4 ? FhirVersions.R401 : FhirVersions.R5)
      if (bundle.resourceType !== 'Bundle' || bundle.type !== 'collection' || bundle.signature !== undefined ||
        bundle.entry?.length !== 3 || bundle.entry.some(entry => entry.resource?.signature !== undefined ||
          entry.request !== undefined || entry.response !== undefined)) return reject(502)
      return new Response(JSON.stringify(bundle), {headers: {
        ...privateHeaders, 'content-type': 'application/fhir+json; fhirVersion=' + release,
      }})
    } catch {
      return reject(502)
    }
  }
}

async function readPdfContentId(response: Response): Promise<string | undefined> {
  const {body} = response
  if (response.status !== 200 || response.headers.get('content-type') !== 'application/pdf' ||
    !body || Number(response.headers.get('content-length')) > maxPdfBytes) {
    await body?.cancel()
    return
  }
  const reader = body.getReader()
  const digest = createHash('sha3-384')
  let size = 0
  try {
    for (;;) {
      const chunk = await reader.read()
      if (chunk.done) break
      size += chunk.value.byteLength
      if (size > maxPdfBytes) {
        await reader.cancel()
        return
      }
      digest.update(chunk.value)
    }
  } finally {
    reader.releaseLock()
  }
  if (size) return buildSha3_384EvidenceContentIdFromDigest(digest.digest())
}
