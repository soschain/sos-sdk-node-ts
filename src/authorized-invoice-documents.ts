import {createRequire} from 'node:module'
import {isAbsolute} from 'node:path'
import {isDeepStrictEqual} from 'node:util'
import {InvoiceClaim} from 'fhir-data-utils-ts/claims'
import {createAuthorizedFhirInvoiceExport, type AuthorizedInvoiceProjection} from './authorized-fhir-invoice-export.js'

type PdfAccess = Readonly<{invoiceReference: string; manifestVersion: string; gatewayAccessToken: string}> & (
  | Readonly<{kind: 'indexed'; artifactId: string; issuerReference: string}>
  | Readonly<{kind: 'disclosed'; grant: Readonly<{id: string; artifactId: string}>}>
)

type InvoiceDocument = Readonly<{
  issuerReference: string
  pdf: PdfAccess
  projection?: Omit<AuthorizedInvoiceProjection, 'invoiceReference' | 'manifestVersion' | 'pdfArtifactId'> & Readonly<{
    /** The trusted authority links this clinical organization to the verified commercial issuer. */
    fhirIssuerReference?: string
  }>
}>

// The deployment-loaded Antifraud SDK owns and validates the transport instance.
type ResolveInvoiceCommunication = (cookie: string, selection: PdfAccess) => Promise<unknown>

type Configuration = Pick<Parameters<typeof createAuthorizedFhirInvoiceExport>[0],
  'portalOrigin' | 'pdfPath' | 'exporterReference' | 'buildCollection'> & Readonly<{
  resolveDocument(cookie: string, invoiceReference: string, manifestVersion: string): Promise<InvoiceDocument | undefined>
  resolveInvoiceCommunication?: ResolveInvoiceCommunication
  createPdfRoute(config: Readonly<{
    portalOrigin: string
    resolveSelection(cookie: string, invoiceReference: string, manifestVersion?: string): Promise<PdfAccess | undefined>
    resolveInvoiceCommunication?(cookie: string, selection: PdfAccess): Promise<unknown>
  }>): (request: Request) => Promise<Response>
}>

/** Use the same current invoice selection for the original PDF and its derived FHIR view. */
export function createAuthorizedPortalInvoiceDocuments(config: Configuration) {
  const {portalOrigin, pdfPath, exporterReference, buildCollection, resolveInvoiceCommunication} = config

  function scopedRoutes() {
    let pinned: InvoiceDocument | undefined
    async function resolve(cookie: string, reference: string, version?: string) {
      if (!version) return undefined
      const selected = structuredClone(await config.resolveDocument(cookie, reference, version))
      if (!selected || selected.pdf.invoiceReference !== reference || selected.pdf.manifestVersion !== version
        || (selected.pdf.kind === 'indexed' && selected.pdf.issuerReference !== selected.issuerReference)) return undefined
      pinned ??= selected
      return isDeepStrictEqual(pinned, selected) ? selected : undefined
    }

    const pdf = config.createPdfRoute({
      portalOrigin,
      async resolveSelection(cookie, reference, version) {
        return (await resolve(cookie, reference, version))?.pdf
      },
      ...(resolveInvoiceCommunication ? {
        async resolveInvoiceCommunication(cookie: string, selection: PdfAccess) {
          const current = await resolve(cookie, selection.invoiceReference, selection.manifestVersion)
          if (!current || !isDeepStrictEqual(current.pdf, selection)) return undefined
          return resolveInvoiceCommunication(cookie, selection)
        },
      } : {}),
    })

    return {pdf, fhir: createAuthorizedFhirInvoiceExport({
      portalOrigin, pdfPath, exporterReference, buildCollection, readVerifiedPdf: pdf,
      async resolveInvoice(cookie, reference, version) {
        const selected = await resolve(cookie, reference, version)
        if (!selected?.projection) return undefined
        const {fhirIssuerReference = selected.issuerReference, ...projection} = selected.projection
        if (projection.invoice.claims[InvoiceClaim.Issuer] !== fhirIssuerReference) return undefined
        const access = selected.pdf
        return {...projection, invoiceReference: reference, manifestVersion: version,
          pdfArtifactId: access.kind === 'indexed' ? access.artifactId : access.grant.artifactId}
      },
    })}
  }

  return {
    async pdf(request: Request) {
      if (request.method === 'GET' && !new URL(request.url).searchParams.get('version')) {
        return Response.json({error: 'An invoice version is required.'}, {status: 400, headers: {
          'cache-control': 'private, no-store', 'x-content-type-options': 'nosniff',
        }})
      }
      return scopedRoutes().pdf(request)
    },
    async fhir(request: Request) {
      return scopedRoutes().fhir(request)
    },
  }
}

type DeploymentAuthority = Pick<Configuration, 'portalOrigin' | 'exporterReference' | 'resolveDocument' | 'resolveInvoiceCommunication'> & Readonly<{
  accessKind: PdfAccess['kind']
  gatewayEndpoint: string
  allowLoopbackTest?: boolean
}>

/** Load exact deployment-pinned packages next to the trusted portal authority. */
export function openConfiguredPortalInvoiceDocuments(authorityPath: string, accessKind: PdfAccess['kind']) {
  if (!isAbsolute(authorityPath) || !authorityPath.endsWith('.cjs')) {
    throw new TypeError('A configured invoice document authority is required.')
  }
  const load = createRequire(authorityPath)
  const authority = load(authorityPath) as DeploymentAuthority
  if (authority?.accessKind !== accessKind || typeof authority.resolveDocument !== 'function') {
    throw new TypeError('The portal requires a matching invoice document authority.')
  }
  const {createVerifiedInvoicePdfRoute, AntifraudGatewayClient} = load('antifraud-sdk-node-ts') as {
    createVerifiedInvoicePdfRoute(config: Parameters<Configuration['createPdfRoute']>[0] & {
      gatewayEndpoint: string; allowLoopbackTest?: boolean
    }): ReturnType<Configuration['createPdfRoute']>
    AntifraudGatewayClient?: {prototype?: {prepareIndexedInvoiceVerification?: unknown; prepareDisclosedInvoiceVerification?: unknown}}
  }
  const {buildDocumentBackedInvoiceCollection} = load('fhir-data-utils-ts') as {
    buildDocumentBackedInvoiceCollection: Configuration['buildCollection']
  }
  if (typeof createVerifiedInvoicePdfRoute !== 'function' || typeof buildDocumentBackedInvoiceCollection !== 'function') {
    throw new TypeError('The portal requires the pinned invoice document packages.')
  }
  const {resolveInvoiceCommunication} = authority
  const requiredMethod = accessKind === 'indexed' ? 'prepareIndexedInvoiceVerification' : 'prepareDisclosedInvoiceVerification'
  if (resolveInvoiceCommunication !== undefined && (typeof resolveInvoiceCommunication !== 'function'
    || typeof AntifraudGatewayClient?.prototype?.[requiredMethod] !== 'function')) {
    throw new TypeError('Encrypted invoice verification requires a matching authority and a compatible Antifraud SDK.')
  }
  return createAuthorizedPortalInvoiceDocuments({
    portalOrigin: authority.portalOrigin, pdfPath: '/api/invoices/pdf', exporterReference: authority.exporterReference,
    buildCollection: buildDocumentBackedInvoiceCollection,
    ...(resolveInvoiceCommunication ? {resolveInvoiceCommunication: resolveInvoiceCommunication.bind(authority)} : {}),
    createPdfRoute: config => createVerifiedInvoicePdfRoute({
      ...config, gatewayEndpoint: authority.gatewayEndpoint, allowLoopbackTest: authority.allowLoopbackTest,
    }),
    async resolveDocument(cookie, reference, version) {
      const selection = await authority.resolveDocument(cookie, reference, version)
      return selection?.pdf.kind === accessKind ? selection : undefined
    },
  })
}
